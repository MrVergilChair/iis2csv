<#
.SYNOPSIS
    Parse IIS logs into one easy-to-read CSV.

.DESCRIPTION
    Point iis2csv at an inetpub folder, or any folder holding IIS logs (a
    triage collection, a copied LogFiles folder, a mounted image). It finds
    the IIS W3C logs by reading their headers, so renamed or reorganized
    folders still work. It combines every site into one CSV sorted by time,
    and writes a summary to the console and to a .txt file next to it.

    Log values are written exactly as IIS logged them. The evidence folder is
    only read, never changed.

.PARAMETER Path
    The inetpub folder, or any folder that contains IIS logs.

.PARAMETER OutputPath
    Folder to write the CSV and summary to. Defaults to the current folder.

.PARAMETER From
    Optional. Keep only rows at or after this UTC time, e.g. "2026-12-08 14:00".

.PARAMETER To
    Optional. Keep only rows at or before this UTC time. A date alone covers that
    whole day; a time to the minute covers that whole minute.

.PARAMETER Help
    Show the arguments iis2csv accepts (also -h).

.EXAMPLE
    .\iis2csv.ps1 -Path D:\Collection\C\inetpub

.EXAMPLE
    .\iis2csv.ps1 -Path E:\inetpub -OutputPath C:\Cases\Case42
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string]$Path,

    [string]$OutputPath = (Get-Location).ProviderPath,

    # Optional time window (UTC, the time zone IIS logs in). Both ends inclusive.
    [string]$From,
    [string]$To,

    [Alias('h')]
    [switch]$Help,

    # Catches anything not listed above, so a typo gets a clear message.
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Unknown
)

$ErrorActionPreference = 'Stop'
# No PowerShell progress boxes: they draw over the top of the window.
$ProgressPreference = 'SilentlyContinue'
# The one place the version is set; the banner and summary read it.
$ToolVersion = '1.0.0'

# ---------------------------------------------------------------------------
# Parsing core (C# compiled at run time; C# 5 so Windows PowerShell 5.1 builds it)
# ---------------------------------------------------------------------------
$ParserSource = @'
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

namespace Iis2Csv
{
    public static class Info
    {
        public const string Version = "__VERSION__";
    }

    public class LogFile
    {
        public string FullPath;
        public string RelPath;
        public string FolderName;
        public int Index;
        public string Kind = "Unknown";   // W3C, HTTPERR, NotIIS, Empty, Zeroed, Error
        public bool Ansi;                 // not valid UTF-8, read as Windows-1252
        public long Rows;
        public long Bytes;
        public long NulLines;             // lines made only of NUL bytes
        public long NoFieldRows;          // data lines with no #Fields line above them
        public int MaxDisplacement;       // how far (in rows) IIS wrote a row out of time order
        public int Lookahead;
        public string MinTime;
        public string MaxTime;
        public List<string> Fields = new List<string>();
        public string Error;
    }

    public class SiteStat
    {
        public string SiteId;
        public string SiteName;
        public long Rows;
        public string First;
        public string Last;
        public Dictionary<int, bool> Files = new Dictionary<int, bool>();
        public int FileCount { get { return Files.Count; } }
    }

    public class WalkResult
    {
        public List<string> Logs = new List<string>();
        public List<string> Configs = new List<string>();
        public List<string> Errors = new List<string>();
        public List<string> SkippedLinks = new List<string>();
    }

    // Folder walk that does not follow junctions or symbolic links: on a
    // mounted image those point back into the analyst's own drive.
    public static class Walker
    {
        public static WalkResult Walk(string root)
        {
            WalkResult res = new WalkResult();
            Stack<string> stack = new Stack<string>();
            stack.Push(root);
            while (stack.Count > 0)
            {
                string dir = stack.Pop();
                string[] files, dirs;
                try
                {
                    files = Directory.GetFiles(dir);
                    dirs = Directory.GetDirectories(dir);
                }
                catch (Exception e)
                {
                    res.Errors.Add(dir + "  (" + e.Message + ")");
                    continue;
                }
                foreach (string f in files)
                {
                    string name = Path.GetFileName(f);
                    if (name.EndsWith(".log", StringComparison.OrdinalIgnoreCase)) res.Logs.Add(f);
                    else if (name.Equals("applicationHost.config", StringComparison.OrdinalIgnoreCase)) res.Configs.Add(f);
                }
                foreach (string d in dirs)
                {
                    FileAttributes a;
                    try { a = File.GetAttributes(d); }
                    catch (Exception e) { res.Errors.Add(d + "  (" + e.Message + ")"); continue; }
                    if ((a & FileAttributes.ReparsePoint) != 0) { res.SkippedLinks.Add(d); continue; }
                    stack.Push(d);
                }
            }
            res.Logs.Sort(StringComparer.OrdinalIgnoreCase);
            return res;
        }
    }

    internal static class Util
    {
        public static readonly Encoding StrictUtf8 = new UTF8Encoding(false, true);
        public static readonly Encoding Utf8 = new UTF8Encoding(false);
        public static readonly Encoding Ansi = Encoding.GetEncoding(1252);

        public static StreamReader Open(string path, Encoding enc)
        {
            // ReadWrite|Delete sharing lets us read a log IIS still has open.
            FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete, 1 << 16, FileOptions.SequentialScan);
            return new StreamReader(fs, enc, true, 1 << 16);
        }

        // IIS can leave runs of NUL bytes in a log after a crash or power loss.
        public static string Clean(string line)
        {
            if (line.Length > 0 && (line[0] == '\0' || line[line.Length - 1] == '\0'))
                line = line.Trim('\0');
            return line;
        }

        public static string[] FieldNames(string fieldsLine)
        {
            return fieldsLine.Substring(8).Split(new char[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
        }

        public static string Token(string line, int idx)
        {
            if (idx < 0) return null;
            int start = 0;
            for (int i = 0; i < idx; i++)
            {
                start = line.IndexOf(' ', start);
                if (start < 0) return null;
                start++;
            }
            int end = line.IndexOf(' ', start);
            if (end < 0) end = line.Length;
            return line.Substring(start, end - start);
        }

        public static string Key(string date, string time)
        {
            if (date == null && time == null) return "";
            if (date == null) return time;
            if (time == null) return date;
            return date + " " + time;
        }
    }

    public static class Scanner
    {
        const int MaxLookahead = 100000;

        // Pass 1: identify the file and record its fields, row count, time
        // range and how far out of time order IIS wrote it.
        public static void Scan(LogFile f)
        {
            try
            {
                f.Bytes = new FileInfo(f.FullPath).Length;
                try { ScanWith(f, Util.StrictUtf8); }
                catch (DecoderFallbackException)
                {
                    // Not valid UTF-8 (an older ANSI log): Windows-1252 keeps every byte.
                    f.Ansi = true;
                    ScanWith(f, Util.Ansi);
                }
                f.Lookahead = Math.Min(MaxLookahead, f.MaxDisplacement * 2 + 16);
            }
            catch (Exception e)
            {
                f.Kind = "Error";
                f.Error = e.Message;
            }
        }

        static void ScanWith(LogFile f, Encoding enc)
        {
            f.Kind = "Unknown"; f.Rows = 0; f.NulLines = 0; f.NoFieldRows = 0;
            f.MaxDisplacement = 0; f.MinTime = null; f.MaxTime = null; f.Fields.Clear();
            Dictionary<string, bool> seen = new Dictionary<string, bool>(StringComparer.Ordinal);
            int dateIdx = -1, timeIdx = -1;
            bool anyText = false, inHeader = true, isIis = false, isHttpApi = false, haveFields = false;
            // Running maxima of the timestamps, for measuring out-of-order rows.
            List<string> maxKeys = new List<string>();
            List<long> maxRows = new List<long>();

            using (StreamReader r = Util.Open(f.FullPath, enc))
            {
                string raw;
                while ((raw = r.ReadLine()) != null)
                {
                    string line = Util.Clean(raw);
                    if (line.Length == 0)
                    {
                        if (raw.Length > 0) f.NulLines++;
                        continue;
                    }
                    anyText = true;
                    if (line[0] == '#')
                    {
                        if (inHeader)
                        {
                            if (line.StartsWith("#Software: Microsoft Internet Information Services", StringComparison.OrdinalIgnoreCase)) isIis = true;
                            else if (line.StartsWith("#Software: Microsoft HTTP API", StringComparison.OrdinalIgnoreCase)) isHttpApi = true;
                        }
                        if (line.StartsWith("#Fields:", StringComparison.Ordinal))
                        {
                            string[] names = Util.FieldNames(line);
                            foreach (string n in names)
                                if (!seen.ContainsKey(n)) { seen[n] = true; f.Fields.Add(n); }
                            dateIdx = Array.IndexOf(names, "date");
                            timeIdx = Array.IndexOf(names, "time");
                            haveFields = names.Length > 0;
                        }
                        continue;
                    }

                    if (inHeader)
                    {
                        // The first header block decides what kind of log this is.
                        inHeader = false;
                        if (isHttpApi) { f.Kind = "HTTPERR"; return; }
                        if (!isIis) { f.Kind = "NotIIS"; return; }
                        f.Kind = "W3C";
                    }

                    if (!haveFields) { f.NoFieldRows++; f.Rows++; continue; }
                    string key = Util.Key(Util.Token(line, dateIdx), Util.Token(line, timeIdx));
                    if (f.MinTime == null || string.CompareOrdinal(key, f.MinTime) < 0) f.MinTime = key;
                    if (f.MaxTime == null || string.CompareOrdinal(key, f.MaxTime) > 0) f.MaxTime = key;

                    int last = maxKeys.Count - 1;
                    int cmp = last < 0 ? 1 : string.CompareOrdinal(key, maxKeys[last]);
                    if (cmp > 0) { maxKeys.Add(key); maxRows.Add(f.Rows); }
                    else if (cmp < 0)
                    {
                        // Earliest earlier row with a later time: this row has to move before it.
                        int lo = 0, hi = last;
                        while (lo < hi)
                        {
                            int mid = (lo + hi) / 2;
                            if (string.CompareOrdinal(maxKeys[mid], key) > 0) hi = mid; else lo = mid + 1;
                        }
                        long d = f.Rows - maxRows[lo];
                        if (d > f.MaxDisplacement) f.MaxDisplacement = (int)Math.Min(d, int.MaxValue);
                    }
                    f.Rows++;
                }
            }

            if (inHeader)
            {
                // Headers only, or nothing readable at all.
                if (!anyText) f.Kind = f.Bytes == 0 ? "Empty" : "Zeroed";
                else if (isHttpApi) f.Kind = "HTTPERR";
                else if (isIis) f.Kind = "W3C";
                else f.Kind = "NotIIS";
            }
            if (f.MinTime == null) f.MinTime = "";
            if (f.MaxTime == null) f.MaxTime = "";
        }
    }

    // The columns of one #Fields line, and where each lands in the CSV.
    internal class FieldSet
    {
        public string[] Fields;
        public int[] OutCol;
        public int DateIdx, TimeIdx, SiteIdx, StatusIdx, MethodIdx, ClientIpIdx;
        public bool IsFtp;
    }

    internal class Record
    {
        public string Key;
        public long LineNo;
        public string[] Values;
        public string Note;
        public FieldSet Set;
    }

    // One log file being read, with a look-ahead buffer: IIS writes entries as
    // requests finish, so a file is only roughly in time order.
    internal class Cursor
    {
        public LogFile File;
        public Encoding Enc;
        public StreamReader Reader;
        public bool Opened;
        public bool Eof;
        public string Key;
        public long LinesRead;
        public FieldSet Set;
        public readonly List<Record> Buffer = new List<Record>();
    }

    internal static class Heap
    {
        public static void Push<T>(List<T> h, T item, Comparison<T> cmp)
        {
            h.Add(item);
            int i = h.Count - 1;
            while (i > 0)
            {
                int p = (i - 1) / 2;
                if (cmp(h[i], h[p]) >= 0) break;
                T t = h[i]; h[i] = h[p]; h[p] = t;
                i = p;
            }
        }

        public static T Pop<T>(List<T> h, Comparison<T> cmp)
        {
            T top = h[0];
            int last = h.Count - 1;
            h[0] = h[last];
            h.RemoveAt(last);
            int i = 0;
            while (true)
            {
                int l = 2 * i + 1, r = l + 1, m = i;
                if (l < h.Count && cmp(h[l], h[m]) < 0) m = l;
                if (r < h.Count && cmp(h[r], h[m]) < 0) m = r;
                if (m == i) break;
                T t = h[i]; h[i] = h[m]; h[m] = t;
                i = m;
            }
            return top;
        }
    }

    // Pass 2: merge every file into one CSV in time order. A file is opened
    // only when its earliest row is due, so memory stays small.
    public class Merger : IDisposable
    {
        static readonly Dictionary<string, string> Friendly = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            { "s-computername", "Server Name" }, { "s-ip", "Server IP" }, { "s-port", "Server Port" },
            { "cs-method", "Method" }, { "cs-uri-stem", "URL Path" }, { "cs-uri-query", "Query String" },
            { "cs-username", "Username" }, { "c-ip", "Client IP" }, { "c-port", "Client Port" },
            { "cs-version", "HTTP Version" }, { "cs(User-Agent)", "User Agent" }, { "cs(Cookie)", "Cookie" },
            { "cs(Referer)", "Referrer" }, { "cs-host", "Host" }, { "sc-status", "Status" },
            { "sc-substatus", "Substatus" }, { "sc-win32-status", "Win32 Status" }, { "sc-bytes", "Bytes Sent" },
            { "cs-bytes", "Bytes Received" }, { "time-taken", "Time Taken (ms)" }, { "streamid", "Stream ID" },
            { "x-session", "FTP Session" }, { "x-fullpath", "FTP Full Path" }, { "x-debug", "FTP Debug" }
        };

        static readonly Dictionary<string, string> StatusText = new Dictionary<string, string>
        {
            { "100", "Continue" }, { "101", "Switching Protocols" }, { "200", "OK" }, { "201", "Created" },
            { "202", "Accepted" }, { "203", "Non-Authoritative Information" }, { "204", "No Content" },
            { "205", "Reset Content" }, { "206", "Partial Content" }, { "207", "Multi-Status" },
            { "300", "Multiple Choices" }, { "301", "Moved Permanently" }, { "302", "Found" },
            { "303", "See Other" }, { "304", "Not Modified" }, { "307", "Temporary Redirect" },
            { "308", "Permanent Redirect" }, { "400", "Bad Request" }, { "401", "Unauthorized" },
            { "402", "Payment Required" }, { "403", "Forbidden" }, { "404", "Not Found" },
            { "405", "Method Not Allowed" }, { "406", "Not Acceptable" }, { "407", "Proxy Authentication Required" },
            { "408", "Request Timeout" }, { "409", "Conflict" }, { "410", "Gone" }, { "411", "Length Required" },
            { "412", "Precondition Failed" }, { "413", "Payload Too Large" }, { "414", "URI Too Long" },
            { "415", "Unsupported Media Type" }, { "416", "Range Not Satisfiable" }, { "417", "Expectation Failed" },
            { "421", "Misdirected Request" }, { "422", "Unprocessable Content" }, { "423", "Locked" },
            { "424", "Failed Dependency" }, { "426", "Upgrade Required" }, { "428", "Precondition Required" },
            { "429", "Too Many Requests" }, { "431", "Request Header Fields Too Large" },
            { "451", "Unavailable For Legal Reasons" }, { "500", "Internal Server Error" },
            { "501", "Not Implemented" }, { "502", "Bad Gateway" }, { "503", "Service Unavailable" },
            { "504", "Gateway Timeout" }, { "505", "HTTP Version Not Supported" }
        };

        // Column order, left to right, for triage: who (client IPs, user), what
        // (method, URL, query), did it work (status), what tool (user agent),
        // did data leave (bytes, time). Server details and the rest follow;
        // unknown custom fields come after these, in log order.
        static readonly string[] ColumnPriority = new string[]
        {
            "c-ip", "c-port", "cs-username", "cs-method", "cs-uri-stem", "x-fullpath", "cs-uri-query",
            "sc-status", "cs(User-Agent)", "cs(Referer)", "sc-bytes", "time-taken",
            "s-computername", "s-ip", "s-port", "cs-host", "cs-bytes", "sc-substatus", "sc-win32-status",
            "cs-version", "x-session", "cs(Cookie)", "streamid", "x-debug"
        };

        // Headers proxies use to pass on the real client IP; these go first.
        static bool IsProxyClientHeader(string f)
        {
            string l = f.ToLowerInvariant();
            return l.Contains("forwarded") || l.Contains("real-ip") || l.Contains("client-ip") || l.Contains("connecting-ip");
        }

        static List<string> OrderFields(string[] fields)
        {
            Dictionary<string, int> rank = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < ColumnPriority.Length; i++) rank[ColumnPriority[i]] = i + 1;
            List<KeyValuePair<long, string>> keyed = new List<KeyValuePair<long, string>>();
            for (int i = 0; i < fields.Length; i++)
            {
                int r;
                if (IsProxyClientHeader(fields[i])) r = 0;
                else if (!rank.TryGetValue(fields[i], out r)) r = 1000;
                keyed.Add(new KeyValuePair<long, string>((long)r * 100000 + i, fields[i]));
            }
            keyed.Sort(delegate (KeyValuePair<long, string> a, KeyValuePair<long, string> b) { return a.Key.CompareTo(b.Key); });
            List<string> ordered = new List<string>();
            foreach (KeyValuePair<long, string> kv in keyed) ordered.Add(kv.Value);
            return ordered;
        }

        static readonly char[] CsvSpecial = new char[] { ',', '"', '\r', '\n' };
        static readonly Regex SiteFolder = new Regex(@"^(W3SVC|FTPSVC)(\d+)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        static readonly FieldSet NoFields = new FieldSet
        {
            Fields = new string[0], OutCol = new int[0],
            DateIdx = -1, TimeIdx = -1, SiteIdx = -1, StatusIdx = -1, MethodIdx = -1, ClientIpIdx = -1
        };

        readonly List<Cursor> heap = new List<Cursor>();
        readonly List<Cursor> all = new List<Cursor>();
        readonly Dictionary<string, int> colOf = new Dictionary<string, int>(StringComparer.Ordinal);
        readonly Dictionary<string, string> siteNames;
        readonly Dictionary<string, string> siteNameCache = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string, bool> clientIps = new Dictionary<string, bool>(StringComparer.Ordinal);
        readonly StreamWriter w;
        readonly string[] row;
        readonly int statusMeaningCol = -1, sourceCol, lineCol, noteCol;

        public readonly List<string> Headers = new List<string>();
        public readonly List<string[]> ColumnMap = new List<string[]>();
        public readonly Dictionary<string, SiteStat> Sites = new Dictionary<string, SiteStat>(StringComparer.OrdinalIgnoreCase);
        public readonly Dictionary<string, long> StatusCounts = new Dictionary<string, long>(StringComparer.Ordinal);
        public readonly Dictionary<string, long> MethodCounts = new Dictionary<string, long>(StringComparer.Ordinal);
        public readonly Dictionary<string, long> FtpStatusCounts = new Dictionary<string, long>(StringComparer.Ordinal);
        public readonly Dictionary<string, long> FtpCommandCounts = new Dictionary<string, long>(StringComparer.Ordinal);
        public long RowsWritten;
        public long NotedRows;
        public long NoFieldRows;
        public long OutOfOrderRows;
        public long RowsBefore;   // left out by -From
        public long RowsAfter;    // left out by -To
        public long Processed { get { return RowsWritten + RowsBefore + RowsAfter; } }
        readonly string fromKey;     // inclusive, or null
        readonly string toKeyExcl;   // exclusive, or null
        public string First;
        public string Last;
        public int UniqueClientIps { get { return clientIps.Count; } }

        public Merger(List<LogFile> files, string[] fieldOrder, Dictionary<string, string> siteNamesById, string outPath,
                      string fromKeyInclusive, string toKeyExclusive)
        {
            siteNames = siteNamesById ?? new Dictionary<string, string>();
            fromKey = string.IsNullOrEmpty(fromKeyInclusive) ? null : fromKeyInclusive;
            toKeyExcl = string.IsNullOrEmpty(toKeyExclusive) ? null : toKeyExclusive;

            AddColumn("Timestamp (UTC)", "date + time");
            AddColumn("Site ID", "s-sitename (or the log folder name)");
            AddColumn("Site Name", "applicationHost.config");
            foreach (string f in OrderFields(fieldOrder))
            {
                if (f == "date" || f == "time" || f == "s-sitename" || colOf.ContainsKey(f)) continue;
                string header;
                if (!Friendly.TryGetValue(f, out header)) header = f;
                colOf[f] = Headers.Count;
                AddColumn(header, f);
                if (f == "sc-status")
                {
                    statusMeaningCol = Headers.Count;
                    AddColumn("Status Meaning", "added: HTTP reason phrase for Status (not set for FTP)");
                }
            }
            sourceCol = Headers.Count; AddColumn("Source File", "added: log file the row came from");
            lineCol = Headers.Count; AddColumn("Line Number", "added: line in that log file");
            noteCol = Headers.Count; AddColumn("Parse Note", "added: only set when a line did not match its #Fields header");
            row = new string[Headers.Count];

            foreach (LogFile lf in files)
            {
                if (lf.Kind != "W3C" || lf.Rows == 0) continue;
                // A file wholly outside the window is counted, not read again.
                if (lf.NoFieldRows == 0 && lf.MaxTime.Length > 0)
                {
                    if (fromKey != null && string.CompareOrdinal(lf.MaxTime, fromKey) < 0) { RowsBefore += lf.Rows; continue; }
                    if (toKeyExcl != null && string.CompareOrdinal(lf.MinTime, toKeyExcl) >= 0) { RowsAfter += lf.Rows; continue; }
                }
                Cursor c = new Cursor();
                c.File = lf;
                c.Enc = lf.Ansi ? Util.Ansi : Util.Utf8;
                c.Key = lf.MinTime ?? "";
                all.Add(c);
                Heap.Push(heap, c, CompareCursor);
            }

            FileStream fs = new FileStream(outPath, FileMode.CreateNew, FileAccess.Write, FileShare.Read, 1 << 20);
            w = new StreamWriter(fs, new UTF8Encoding(true), 1 << 20);
            w.NewLine = "\r\n";
            for (int i = 0; i < Headers.Count; i++)
            {
                if (i > 0) w.Write(',');
                WriteField(Headers[i]);
            }
            w.WriteLine();
        }

        void AddColumn(string header, string source)
        {
            Headers.Add(header);
            ColumnMap.Add(new string[] { header, source });
        }

        // Writes up to maxRows rows. Returns false when every file is done.
        public bool Step(int maxRows)
        {
            int n = 0;
            while (heap.Count > 0 && n < maxRows)
            {
                Cursor c = Heap.Pop(heap, CompareCursor);
                if (!c.Opened)
                {
                    c.Opened = true;
                    c.Reader = Util.Open(c.File.FullPath, c.Enc);
                }
                else
                {
                    Record rec = Heap.Pop(c.Buffer, CompareRecord);
                    // Rows with no timestamp (no #Fields header) are always kept.
                    if (fromKey != null && rec.Key.Length > 0 && string.CompareOrdinal(rec.Key, fromKey) < 0) RowsBefore++;
                    else if (toKeyExcl != null && rec.Key.Length > 0 && string.CompareOrdinal(rec.Key, toKeyExcl) >= 0) RowsAfter++;
                    else WriteRow(c, rec);
                    n++;
                }
                Fill(c);
                if (c.Buffer.Count > 0)
                {
                    c.Key = c.Buffer[0].Key;
                    Heap.Push(heap, c, CompareCursor);
                }
                else Close(c);
            }
            return heap.Count > 0;
        }

        void Fill(Cursor c)
        {
            int size = Math.Max(1, c.File.Lookahead);
            while (!c.Eof && c.Buffer.Count < size)
            {
                Record r = ReadRecord(c);
                if (r == null) { c.Eof = true; break; }
                Heap.Push(c.Buffer, r, CompareRecord);
            }
        }

        Record ReadRecord(Cursor c)
        {
            string line;
            while ((line = c.Reader.ReadLine()) != null)
            {
                c.LinesRead++;
                line = Util.Clean(line);
                if (line.Length == 0) continue;
                if (line[0] == '#')
                {
                    if (line.StartsWith("#Fields:", StringComparison.Ordinal)) c.Set = MakeFieldSet(Util.FieldNames(line));
                    continue;
                }

                Record rec = new Record();
                rec.LineNo = c.LinesRead;
                if (c.Set == null)
                {
                    // No #Fields header above this line: keep the whole line in Parse Note.
                    rec.Set = NoFields;
                    rec.Values = new string[0];
                    rec.Key = "";
                    rec.Note = "No #Fields header above this line. Raw line: " + line;
                    return rec;
                }

                string[] v = line.Split(' ');
                int nf = c.Set.Fields.Length;
                if (v.Length > nf)
                {
                    // Keep everything: the overflow goes into the last column.
                    rec.Note = (v.Length - nf) + " more value(s) than #Fields; the extra values are in the last column";
                    string[] fixedV = new string[nf];
                    Array.Copy(v, fixedV, nf - 1);
                    fixedV[nf - 1] = string.Join(" ", v, nf - 1, v.Length - nf + 1);
                    v = fixedV;
                }
                else if (v.Length < nf)
                {
                    rec.Note = (nf - v.Length) + " value(s) fewer than #Fields; the last column(s) are empty";
                    string[] padded = new string[nf];
                    Array.Copy(v, padded, v.Length);
                    v = padded;
                }
                rec.Values = v;
                rec.Set = c.Set;
                rec.Key = Util.Key(c.Set.DateIdx >= 0 ? v[c.Set.DateIdx] : null,
                                   c.Set.TimeIdx >= 0 ? v[c.Set.TimeIdx] : null) ?? "";
                return rec;
            }
            return null;
        }

        FieldSet MakeFieldSet(string[] names)
        {
            if (names.Length == 0) return null;
            FieldSet s = new FieldSet();
            s.Fields = names;
            s.OutCol = new int[names.Length];
            for (int i = 0; i < names.Length; i++)
            {
                int col;
                s.OutCol[i] = colOf.TryGetValue(names[i], out col) ? col : -1;
            }
            s.DateIdx = Array.IndexOf(names, "date");
            s.TimeIdx = Array.IndexOf(names, "time");
            s.SiteIdx = Array.IndexOf(names, "s-sitename");
            s.StatusIdx = Array.IndexOf(names, "sc-status");
            s.MethodIdx = Array.IndexOf(names, "cs-method");
            s.ClientIpIdx = Array.IndexOf(names, "c-ip");
            s.IsFtp = Array.IndexOf(names, "x-session") >= 0 || Array.IndexOf(names, "x-fullpath") >= 0;
            return s;
        }

        void WriteRow(Cursor c, Record rec)
        {
            string[] v = rec.Values;
            FieldSet fs = rec.Set;
            Array.Clear(row, 0, row.Length);

            string siteId = (fs.SiteIdx >= 0 && !string.IsNullOrEmpty(v[fs.SiteIdx]) && v[fs.SiteIdx] != "-")
                ? v[fs.SiteIdx] : c.File.FolderName;
            bool ftp = fs.IsFtp || siteId.StartsWith("FTPSVC", StringComparison.OrdinalIgnoreCase);
            string siteName = SiteName(siteId);
            row[0] = rec.Key;
            row[1] = siteId;
            row[2] = siteName;
            for (int i = 0; i < v.Length; i++)
                if (fs.OutCol[i] >= 0) row[fs.OutCol[i]] = v[i];
            string status = fs.StatusIdx >= 0 ? v[fs.StatusIdx] : null;
            if (statusMeaningCol >= 0 && status != null && !ftp)
            {
                string text;
                if (StatusText.TryGetValue(status, out text)) row[statusMeaningCol] = text;
            }
            row[sourceCol] = c.File.RelPath;
            row[lineCol] = rec.LineNo.ToString(CultureInfo.InvariantCulture);
            row[noteCol] = rec.Note;

            for (int i = 0; i < row.Length; i++)
            {
                if (i > 0) w.Write(',');
                WriteField(row[i]);
            }
            w.WriteLine();

            RowsWritten++;
            if (rec.Set == NoFields) NoFieldRows++;
            else if (rec.Note != null) NotedRows++;
            if (rec.Key.Length > 0)
            {
                // A row older than one already written means IIS wrote it later than
                // the look-ahead covered. It is still written; the summary counts it.
                if (Last != null && string.CompareOrdinal(rec.Key, Last) < 0) OutOfOrderRows++;
                if (First == null || string.CompareOrdinal(rec.Key, First) < 0) First = rec.Key;
                if (Last == null || string.CompareOrdinal(rec.Key, Last) > 0) Last = rec.Key;
            }

            SiteStat s;
            if (!Sites.TryGetValue(siteId, out s))
            {
                s = new SiteStat();
                s.SiteId = siteId;
                s.SiteName = siteName;
                Sites[siteId] = s;
            }
            s.Rows++;
            s.Files[c.File.Index] = true;
            if (rec.Key.Length > 0)
            {
                if (s.First == null || string.CompareOrdinal(rec.Key, s.First) < 0) s.First = rec.Key;
                if (s.Last == null || string.CompareOrdinal(rec.Key, s.Last) > 0) s.Last = rec.Key;
            }

            if (status != null) Count(ftp ? FtpStatusCounts : StatusCounts, status);
            if (fs.MethodIdx >= 0 && v[fs.MethodIdx] != null) Count(ftp ? FtpCommandCounts : MethodCounts, v[fs.MethodIdx]);
            if (fs.ClientIpIdx >= 0 && v[fs.ClientIpIdx] != null) clientIps[v[fs.ClientIpIdx]] = true;
        }

        static void Count(Dictionary<string, long> d, string k)
        {
            long n;
            d.TryGetValue(k, out n);
            d[k] = n + 1;
        }

        // Only W3SVC<n> / FTPSVC<n> map to IIS site <n>.
        string SiteName(string siteId)
        {
            string name;
            if (siteNameCache.TryGetValue(siteId, out name)) return name;
            name = "";
            Match m = SiteFolder.Match(siteId);
            string found;
            if (m.Success && siteNames.TryGetValue(m.Groups[2].Value, out found)) name = found ?? "";
            siteNameCache[siteId] = name;
            return name;
        }

        void WriteField(string s)
        {
            if (string.IsNullOrEmpty(s)) return;
            if (s.IndexOfAny(CsvSpecial) < 0) { w.Write(s); return; }
            w.Write('"');
            w.Write(s.Replace("\"", "\"\""));
            w.Write('"');
        }

        // Files by their next row's time; rows by time, then original line.
        static int CompareCursor(Cursor a, Cursor b)
        {
            int r = string.CompareOrdinal(a.Key, b.Key);
            return r != 0 ? r : a.File.Index.CompareTo(b.File.Index);
        }

        static int CompareRecord(Record a, Record b)
        {
            int r = string.CompareOrdinal(a.Key, b.Key);
            return r != 0 ? r : a.LineNo.CompareTo(b.LineNo);
        }

        static void Close(Cursor c)
        {
            if (c.Reader != null) { c.Reader.Dispose(); c.Reader = null; }
        }

        public void Dispose()
        {
            foreach (Cursor c in all) Close(c);
            w.Flush();
            w.Dispose();
        }
    }
}
'@

# ---------------------------------------------------------------------------
# Console helpers
# ---------------------------------------------------------------------------
function Show-Banner {
    $art = @(
        '   _  _       ____',
        '  (_)(_) ___ |___ \   ___  ___ __   __',
        '  | || |/ __|  __) | / __|/ __|\ \ / /',
        '  | || |\__ \ / __/ | (__ \__ \ \ V /',
        '  |_||_||___/|_____| \___||___/  \_/'
    )
    $artWidth = 0
    foreach ($l in $art) { if ($l.Length -gt $artWidth) { $artWidth = $l.Length } }
    $inner = $artWidth + 8
    $rows = New-Object 'System.Collections.Generic.List[object]'
    $rows.Add(@('', 'Cyan'))
    foreach ($l in $art) { $rows.Add(@($l.PadRight($artWidth), 'Cyan')) }
    $rows.Add(@('', 'Cyan'))
    $rows.Add(@('IIS logs -> one easy-to-read CSV', 'White'))
    $rows.Add(@(('by MrVergilChair  |  v{0}' -f $ToolVersion), 'Gray'))
    $rows.Add(@('', 'Cyan'))

    $stars = '*' * ($inner + 2)
    Write-Host ''
    Write-Host ('  ' + $stars) -ForegroundColor Yellow
    foreach ($r in $rows) {
        $text = $r[0]
        $left = [int][Math]::Floor(($inner - $text.Length) / 2)
        $line = (' ' * $left) + $text + (' ' * ($inner - $left - $text.Length))
        Write-Host '  *' -NoNewline -ForegroundColor Yellow
        Write-Host $line -NoNewline -ForegroundColor $r[1]
        Write-Host '*' -ForegroundColor Yellow
    }
    Write-Host ('  ' + $stars) -ForegroundColor Yellow
    Write-Host ''
}

# Progress: one line per step. The current step's line updates in place,
# below the banner, and stays on screen with its result when it finishes.
$script:StepCount = 4
$script:StepPrefix = ''
$script:StepClock = [Diagnostics.Stopwatch]::StartNew()

function Format-StepText([string]$Text, [int]$Used) {
    $width = 120
    try { if ([Console]::WindowWidth -gt 20) { $width = [Console]::WindowWidth } } catch { <# no console window (output redirected): keep 120 #> }
    $room = [Math]::Max(10, $width - $script:StepPrefix.Length - $Used - 1)
    if ($Text.Length -gt $room) { $Text = $Text.Substring(0, $room) }
    return $Text.PadRight($room)
}

function Start-Step([int]$Number, [string]$Label) {
    $script:StepPrefix = ('  [{0}/{1}] {2} ' -f $Number, $script:StepCount, $Label).PadRight(40, '.') + ' '
    $script:StepClock.Restart()
    Write-Host $script:StepPrefix -NoNewline -ForegroundColor Yellow
}

function Update-Step([string]$Text, [switch]$Force) {
    if (-not $Force -and $script:StepClock.ElapsedMilliseconds -lt 250) { return }
    $script:StepClock.Restart()
    Write-Host ("`r" + $script:StepPrefix) -NoNewline -ForegroundColor Yellow
    Write-Host (Format-StepText $Text 0) -NoNewline
}

function Complete-Step([string]$Text) {
    Write-Host ("`r" + $script:StepPrefix) -NoNewline -ForegroundColor Yellow
    Write-Host 'done   ' -NoNewline -ForegroundColor Green
    Write-Host (Format-StepText $Text 7)
}

function Format-Eta([double]$Seconds) {
    $t = [TimeSpan]::FromSeconds([Math]::Ceiling($Seconds))
    if ($t.TotalHours -ge 1) { return '{0}h {1:00}m' -f [Math]::Floor($t.TotalHours), $t.Minutes }
    if ($t.TotalMinutes -ge 1) { return '{0}m {1:00}s' -f $t.Minutes, $t.Seconds }
    return '{0}s' -f $t.Seconds
}

function Format-Size([double]$Bytes) {
    if ($Bytes -ge 1GB) { return '{0:N2} GB' -f ($Bytes / 1GB) }
    if ($Bytes -ge 1MB) { return '{0:N1} MB' -f ($Bytes / 1MB) }
    if ($Bytes -ge 1KB) { return '{0:N1} KB' -f ($Bytes / 1KB) }
    return "$Bytes bytes"
}

# Full path of a folder (existing or not), keeping the slash on a drive root
# so "E:\" does not turn into "E:" (which means E:'s current folder).
function Get-FullFolderPath([string]$P) {
    $full = [IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($P))
    if ($full -ne [IO.Path]::GetPathRoot($full)) { $full = $full.TrimEnd('\', '/') }
    return $full
}

function Get-RelativePath([string]$Root, [string]$Full) {
    if ($Full.StartsWith($Root, [StringComparison]::OrdinalIgnoreCase)) {
        return $Full.Substring($Root.Length).TrimStart('\', '/')
    }
    return $Full
}

function Get-SiteNumber([string]$SiteId) {
    if ($SiteId -match '^(W3SVC|FTPSVC)(\d+)$') { return [int]$Matches[2] }
    return [int]::MaxValue
}

function Get-MaxLength($Items) {
    $max = 0
    foreach ($s in $Items) { if ($s -and $s.Length -gt $max) { $max = $s.Length } }
    return $max
}

# Turns a -From/-To value into the log's own sortable form ("yyyy-MM-dd HH:mm:ss").
# Returns @(inclusiveStart, exclusiveEnd); the end covers the precision given
# (whole day, whole minute, or that second).
function ConvertTo-Window([string]$Text, [string]$Name) {
    $t = $Text.Trim().Trim('"').TrimEnd('Z', 'z').Replace('T', ' ')
    $formats = @(
        @('yyyy-MM-dd', 'day'), @('yyyy-MM-dd HH:mm', 'minute'), @('yyyy-MM-dd HH:mm:ss', 'second'),
        @('yyyy/MM/dd', 'day'), @('yyyy/MM/dd HH:mm', 'minute'), @('yyyy/MM/dd HH:mm:ss', 'second')
    )
    foreach ($f in $formats) {
        $dt = [datetime]::MinValue
        if ([datetime]::TryParseExact($t, $f[0], [Globalization.CultureInfo]::InvariantCulture,
                [Globalization.DateTimeStyles]::None, [ref]$dt)) {
            $end = switch ($f[1]) { 'day' { $dt.AddDays(1) } 'minute' { $dt.AddMinutes(1) } default { $dt.AddSeconds(1) } }
            return @($dt.ToString('yyyy-MM-dd HH:mm:ss'), $end.ToString('yyyy-MM-dd HH:mm:ss'))
        }
    }
    throw ("{0} '{1}' is not a date or time I can read. Use UTC, for example: 2026-12-08   2026-12-08 14:00   2026-12-08 14:00:30" -f $Name, $Text)
}

function Get-CommandLine {
    $parts = @('.\iis2csv.ps1')
    foreach ($k in @('Path', 'OutputPath', 'From', 'To')) {
        if ($PSBoundParameters_Main.ContainsKey($k)) { $parts += ('-{0} "{1}"' -f $k, $PSBoundParameters_Main[$k]) }
    }
    return ($parts -join ' ')
}

function Show-Help {
    $lines = @(
        'Usage',
        '  .\iis2csv.ps1 -Path <folder> [-OutputPath <folder>] [-From <time>] [-To <time>]',
        '',
        'Arguments',
        '  -Path <folder>        Required. The inetpub folder, or any folder that holds IIS',
        '                        logs: a triage collection, a copied LogFiles folder, a',
        '                        mounted drive. Searched recursively; logs are found by their',
        '                        IIS header, so renamed folders work.',
        '  -OutputPath <folder>  Optional. Where the CSV and summary are written.',
        '                        Default: the current folder. Must not be inside -Path, so',
        '                        nothing is ever written into the evidence.',
        '  -From <time>          Optional. Keep only rows at or after this time (UTC).',
        '  -To <time>            Optional. Keep only rows at or before this time (UTC).',
        '                        Formats: 2026-12-08   2026-12-08 14:00   2026-12-08 14:00:30',
        '                        A date alone covers the whole day; a time to the minute',
        '                        covers that whole minute. Without them every row is kept.',
        '                        The summary records the window and how many rows it left out.',
        '  -h, -Help             Show this help.',
        '',
        'Examples',
        '  .\iis2csv.ps1 -Path E:\inetpub',
        '  .\iis2csv.ps1 -Path "D:\Case 42\C\inetpub" -OutputPath C:\Cases\Case42',
        '  .\iis2csv.ps1 -Path E:\inetpub -From "2026-12-08 14:00" -To 2026-12-09',
        '',
        'Output',
        '  iis2csv_<date>_<time>.csv           every request, sorted by time across all sites',
        '  iis2csv_<date>_<time>_summary.txt   the summary shown at the end of the run'
    )
    foreach ($l in $lines) {
        if ($l -and $l[0] -ne ' ') { Write-Host ('  ' + $l) -ForegroundColor Yellow }
        else { Write-Host ('  ' + $l) }
    }
    Write-Host ''
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
$started = Get-Date
$partialPath = $null
$PSBoundParameters_Main = $PSBoundParameters
Show-Banner

if ($Help) {
    Show-Help
    exit 0
}

try {
    if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
        throw "PowerShell is in $($ExecutionContext.SessionState.LanguageMode) mode here, which blocks the parser. Run iis2csv on an analysis machine instead."
    }

    $usage = "Usage: .\iis2csv.ps1 -Path <inetpub or log folder> [-OutputPath <folder>] [-From <time>] [-To <time>]   (-h for help)"
    if ($Unknown) {
        throw ("Unknown argument(s): {0}`n  {1}" -f ($Unknown -join ' '), $usage)
    }
    if ([string]::IsNullOrWhiteSpace($Path)) {
        throw "No folder given. Point -Path at the inetpub folder, or any folder that holds IIS logs.`n  $usage"
    }
    $root = Get-FullFolderPath $Path
    if (-not [IO.Directory]::Exists($root)) {
        if ([IO.File]::Exists($root)) {
            throw "-Path must be a folder, not a file: $Path`n  $usage"
        }
        throw "Folder not found: $Path`n  $usage"
    }

    $fromKey = $null; $toKeyExcl = $null
    if ($PSBoundParameters.ContainsKey('From')) { $fromKey = (ConvertTo-Window $From '-From')[0] }
    if ($PSBoundParameters.ContainsKey('To')) { $toKeyExcl = (ConvertTo-Window $To '-To')[1] }
    if ($fromKey -and $toKeyExcl -and [string]::CompareOrdinal($fromKey, $toKeyExcl) -ge 0) {
        throw "-From ($From) is after -To ($To).`n  $usage"
    }
    $windowText = $null
    if ($fromKey -or $toKeyExcl) {
        $startText = if ($fromKey) { $fromKey } else { '(start of logs)' }
        $endText = if ($toKeyExcl) { ([datetime]::ParseExact($toKeyExcl, 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)).AddSeconds(-1).ToString('yyyy-MM-dd HH:mm:ss') } else { '(end of logs)' }
        $windowText = '{0}  to  {1}' -f $startText, $endText
    }

    # Check the output folder BEFORE creating anything, so nothing is ever
    # written into the evidence.
    $outDir = Get-FullFolderPath $OutputPath
    $rootCheck = $root.TrimEnd('\') + '\'
    $outCheck = $outDir.TrimEnd('\') + '\'
    if ($outCheck.StartsWith($rootCheck, [StringComparison]::OrdinalIgnoreCase)) {
        throw "The output folder is inside the folder being parsed. Run iis2csv from another folder, or use -OutputPath, so nothing is written into the evidence."
    }
    if (-not [IO.Directory]::Exists($outDir)) {
        New-Item -ItemType Directory -Path $outDir | Out-Null
    }

    $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $csvPath = Join-Path $outDir "iis2csv_$stamp.csv"
    $txtPath = Join-Path $outDir "iis2csv_${stamp}_summary.txt"

    if ('Iis2Csv.Info' -as [type]) {
        if ([Iis2Csv.Info]::Version -ne $ToolVersion) {
            throw "A different version of iis2csv was already loaded in this PowerShell window. Open a new window and run it again."
        }
    } else {
        Add-Type -TypeDefinition $ParserSource.Replace('__VERSION__', $ToolVersion) -Language CSharp
    }

    Write-Host ('  Input:   ' + $root)
    Write-Host ('  Output:  ' + $outDir)
    if ($windowText) { Write-Host ('  Window:  ' + $windowText + '  (UTC)') -ForegroundColor Cyan }
    Write-Host ''

    # 1. Find candidate files ------------------------------------------------
    Start-Step 1 'Finding logs'
    $walk = [Iis2Csv.Walker]::Walk($root)
    Complete-Step ("{0:N0} .log file(s) found" -f $walk.Logs.Count)

    # 2. Identify IIS logs (by header, not by name) --------------------------
    Start-Step 2 'Reading log headers'
    $files = New-Object 'System.Collections.Generic.List[Iis2Csv.LogFile]'
    $sizes = @{}
    $totalBytes = [double]0
    foreach ($p in $walk.Logs) {
        try { $len = (New-Object IO.FileInfo $p).Length } catch { $len = 0 }
        $sizes[$p] = $len
        $totalBytes += $len
    }
    $doneBytes = [double]0
    $i = 0
    foreach ($p in $walk.Logs) {
        $pct = if ($totalBytes -gt 0) { [int][Math]::Floor(100 * $doneBytes / $totalBytes) } else { 0 }
        Update-Step ("{0,3}%   {1:N0} of {2:N0} files" -f $pct, $i, $walk.Logs.Count)
        $lf = New-Object Iis2Csv.LogFile
        $lf.FullPath = $p
        $lf.RelPath = Get-RelativePath $root $p
        $lf.FolderName = [IO.Path]::GetFileName([IO.Path]::GetDirectoryName($p))
        $lf.Index = $i
        [Iis2Csv.Scanner]::Scan($lf)
        $files.Add($lf)
        $doneBytes += $sizes[$p]
        $i++
    }

    $w3c = @($files | Where-Object { $_.Kind -eq 'W3C' })
    $httperr = @($files | Where-Object { $_.Kind -eq 'HTTPERR' })
    $blank = @($files | Where-Object { $_.Kind -eq 'Empty' -or $_.Kind -eq 'Zeroed' })
    $notIis = @($files | Where-Object { $_.Kind -eq 'NotIIS' })
    $failed = @($files | Where-Object { $_.Kind -eq 'Error' })
    $totalRows = [long]0
    $w3cBytes = [double]0
    foreach ($f in $w3c) { $totalRows += $f.Rows; $w3cBytes += $f.Bytes }

    if ($w3c.Count -eq 0) {
        Write-Host ''
        throw "No IIS W3C logs found under $root"
    }
    Complete-Step ("{0:N0} IIS log(s), {1:N0} rows" -f $w3c.Count, $totalRows)

    # 3. Site names from IIS config (later copies win) -----------------------
    $siteNames = New-Object 'System.Collections.Generic.Dictionary[string,string]'
    $configUsed = $null
    $configErrors = @()
    $configs = @($walk.Configs | ForEach-Object { New-Object IO.FileInfo $_ } | Sort-Object LastWriteTimeUtc, FullName)
    foreach ($cfg in $configs) {
        try {
            $settings = New-Object System.Xml.XmlReaderSettings
            $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
            $settings.XmlResolver = $null
            $reader = [System.Xml.XmlReader]::Create($cfg.FullName, $settings)
            try {
                $xml = New-Object System.Xml.XmlDocument
                $xml.Load($reader)
            } finally { $reader.Close() }
            $siteNodes = $xml.SelectNodes('/configuration/system.applicationHost/sites/site')
            foreach ($node in $siteNodes) {
                $id = $node.GetAttribute('id')
                if ($id) { $siteNames[$id] = $node.GetAttribute('name') }
            }
            if ($siteNodes.Count -gt 0) { $configUsed = $cfg }
        } catch {
            # A damaged config copy just means fewer site names; note it in the summary.
            $configErrors += $cfg
        }
    }

    # 4. Merge everything into one time-ordered CSV --------------------------
    $fieldOrder = New-Object 'System.Collections.Generic.List[string]'
    foreach ($f in $w3c) {
        foreach ($name in $f.Fields) { if (-not $fieldOrder.Contains($name)) { $fieldOrder.Add($name) } }
    }

    Start-Step 3 'Parsing and sorting by time'
    $partialPath = $csvPath + '.partial'
    $merger = [Iis2Csv.Merger]::new($files, $fieldOrder.ToArray(), $siteNames, $partialPath, $fromKey, $toKeyExcl)
    $clock = [Diagnostics.Stopwatch]::StartNew()
    try {
        $more = $true
        while ($more) {
            $more = $merger.Step(100000)
            $done = $merger.Processed
            $rate = if ($clock.Elapsed.TotalSeconds -gt 0) { $done / $clock.Elapsed.TotalSeconds } else { 0 }
            $pct = if ($totalRows -gt 0) { [int][Math]::Min(100, [Math]::Floor(100 * $done / $totalRows)) } else { 100 }
            $left = if ($rate -gt 0) { ($totalRows - $done) / $rate } else { -1 }
            $eta = if ($left -lt 0) { '' } elseif ($left -lt 1) { 'almost done' } else { 'about ' + (Format-Eta $left) + ' left' }
            Update-Step ("{0,3}%   {1:N0} of {2:N0} rows   {3}" -f $pct, $done, $totalRows, $eta)
        }
    } finally {
        $merger.Dispose()
    }
    Move-Item -LiteralPath $partialPath -Destination $csvPath
    $partialPath = $null
    Complete-Step ("{0:N0} rows in {1:N1}s" -f $merger.RowsWritten, $clock.Elapsed.TotalSeconds)

    Start-Step 4 'Hashing the CSV'
    $csvItem = Get-Item -LiteralPath $csvPath
    $hash = (Get-FileHash -LiteralPath $csvPath -Algorithm SHA256).Hash
    Complete-Step ('SHA-256 ' + $hash.Substring(0, 16) + '...')
    $elapsed = (Get-Date) - $started
    $took = '{0:00}:{1:mm\:ss}' -f [Math]::Floor($elapsed.TotalHours), $elapsed

    # 5. Summary --------------------------------------------------------------
    $Summary = New-Object 'System.Collections.Generic.List[string]'
    $Summary.Add('iis2csv summary')
    $Summary.Add('===============')
    $Summary.Add(("Tool:              iis2csv v{0} by MrVergilChair" -f $ToolVersion))
    $Summary.Add(("Command:           {0}" -f (Get-CommandLine)))
    $Summary.Add(("Run (UTC):         {0}   (took {1})" -f $started.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss'), $took))
    $Summary.Add(("Input folder:      {0}" -f $root))
    $Summary.Add(("Output CSV:        {0}" -f $csvPath))
    $Summary.Add(("CSV size:          {0}" -f (Format-Size $csvItem.Length)))
    $Summary.Add(("CSV SHA-256:       {0}" -f $hash))
    $Summary.Add(("Summary file:      {0}" -f $txtPath))
    $Summary.Add('')
    $Summary.Add(("Rows written:      {0:N0}" -f $merger.RowsWritten))
    if ($merger.Processed -ne $totalRows) {
        $Summary.Add(("Rows at scan time: {0:N0} (a log changed while being read; it may still be in use)" -f $totalRows))
    }
    $Summary.Add(("IIS log files:     {0:N0}  ({1})" -f $w3c.Count, (Format-Size $w3cBytes)))
    if ($windowText) {
        $logMin = ($w3c | Where-Object { $_.MinTime } | ForEach-Object { $_.MinTime } | Sort-Object | Select-Object -First 1)
        $logMax = ($w3c | Where-Object { $_.MaxTime } | ForEach-Object { $_.MaxTime } | Sort-Object | Select-Object -Last 1)
        $Summary.Add(("Window (UTC):      {0}   (-From/-To: this CSV is a slice of the logs)" -f $windowText))
        $Summary.Add(("Left out:          {0:N0} rows before the window, {1:N0} rows after it (the logs hold {2:N0} rows)" -f $merger.RowsBefore, $merger.RowsAfter, $totalRows))
        $Summary.Add(("Logs cover (UTC):  {0}  to  {1}" -f $logMin, $logMax))
    }
    if ($merger.First) {
        $Summary.Add(("Time range (UTC):  {0}  to  {1}" -f $merger.First, $merger.Last))
    } else {
        $Summary.Add('Time range (UTC):  no timestamped rows in the CSV')
    }
    $Summary.Add(("Unique client IPs: {0:N0}" -f $merger.UniqueClientIps))
    if ($merger.NotedRows -gt 0) {
        $Summary.Add(("Odd-length rows:   {0:N0} (see the Parse Note column)" -f $merger.NotedRows))
    }
    if ($merger.NoFieldRows -gt 0) {
        $Summary.Add(("No #Fields header: {0:N0} rows (whole line kept in the Parse Note column)" -f $merger.NoFieldRows))
    }
    if ($merger.OutOfOrderRows -gt 0) {
        $Summary.Add(("Rows out of order: {0:N0} (IIS wrote them far out of time order; kept where they fell)" -f $merger.OutOfOrderRows))
    }
    $Summary.Add('')

    $Summary.Add('Sites')
    $Summary.Add('-----')
    $siteRows = @($merger.Sites.Values | Sort-Object @{ Expression = { Get-SiteNumber $_.SiteId } }, SiteId)
    $idWidth = [Math]::Max(7, (Get-MaxLength ($siteRows | ForEach-Object { $_.SiteId })))
    $nameWidth = [Math]::Max(9, (Get-MaxLength ($siteRows | ForEach-Object { $_.SiteName })))
    $fmt = "{0,-$idWidth}  {1,-$nameWidth}  {2,5}  {3,12}   {4,-19}   {5,-19}"
    $Summary.Add(($fmt -f 'Site ID', 'Site Name', 'Files', 'Rows', 'First (UTC)', 'Last (UTC)'))
    foreach ($s in $siteRows) {
        $nm = if ($s.SiteName) { $s.SiteName } else { '(unknown)' }
        $Summary.Add(($fmt -f $s.SiteId, $nm, $s.FileCount, ('{0:N0}' -f $s.Rows), $s.First, $s.Last))
    }
    if ($configUsed) {
        $Summary.Add(("Site names from:   {0}" -f (Get-RelativePath $root $configUsed.FullName)))
    } else {
        $Summary.Add('Site names from:   none found (no applicationHost.config under the input folder)')
    }

    $sections = @(
        @('HTTP status codes', $merger.StatusCounts),
        @('HTTP methods', $merger.MethodCounts),
        @('FTP status codes', $merger.FtpStatusCounts),
        @('FTP commands', $merger.FtpCommandCounts)
    )
    foreach ($sec in $sections) {
        $counts = $sec[1]
        if ($counts.Count -eq 0) { continue }
        $Summary.Add('')
        $Summary.Add($sec[0])
        $Summary.Add('-' * $sec[0].Length)
        $kw = [Math]::Max(5, (Get-MaxLength $counts.Keys))
        foreach ($kv in ($counts.GetEnumerator() | Sort-Object Value -Descending)) {
            $Summary.Add(("  {0}  {1,12:N0}" -f $kv.Key.PadRight($kw), $kv.Value))
        }
    }
    $Summary.Add('')

    $Summary.Add('Columns in the CSV')
    $Summary.Add('------------------')
    $hw = Get-MaxLength ($merger.ColumnMap | ForEach-Object { $_[0] })
    foreach ($m in $merger.ColumnMap) {
        $Summary.Add(("  {0}  <-  {1}" -f $m[0].PadRight($hw), $m[1]))
    }
    $Summary.Add('')
    $Summary.Add('Values are exactly as IIS logged them ("-" means IIS had no value).')
    $Summary.Add('Tip: open the CSV in Timeline Explorer. Excel stops at 1,048,576 rows, and it can')
    $Summary.Add('treat values starting with = + - @ (attacker-controlled in web logs) as formulas.')

    $ansi = @($w3c | Where-Object { $_.Ansi })
    $nul = @($w3c | Where-Object { $_.NulLines -gt 0 })
    if ($ansi.Count -gt 0 -or $nul.Count -gt 0) {
        $Summary.Add('')
        $Summary.Add('Notes on parsed files')
        $Summary.Add('---------------------')
        foreach ($f in $nul) { $Summary.Add(("  Lines of NUL bytes ({0:N0}) inside: {1}  (crash, power loss or tampering)" -f $f.NulLines, $f.RelPath)) }
        foreach ($f in $ansi) { $Summary.Add(("  Not valid UTF-8, read as Windows-1252: {0}" -f $f.RelPath)) }
    }

    $anyNotParsed = $httperr.Count + $blank.Count + $notIis.Count + $failed.Count + $configErrors.Count + $walk.Errors.Count + $walk.SkippedLinks.Count
    if ($anyNotParsed -gt 0) {
        $Summary.Add('')
        $Summary.Add('Not parsed')
        $Summary.Add('----------')
        foreach ($f in $blank) {
            $why = if ($f.Kind -eq 'Empty') { 'empty (0 bytes)' } else { 'only NUL bytes, ' + (Format-Size $f.Bytes) }
            $Summary.Add(("  Log is {0}: {1}  (worth a look: wiped or crashed?)" -f $why, $f.RelPath))
        }
        foreach ($f in $httperr) { $Summary.Add(("  HTTPERR log (not supported yet): {0}" -f $f.RelPath)) }
        foreach ($f in $failed) { $Summary.Add(("  Could not read: {0}  ({1})" -f $f.RelPath, $f.Error)) }
        $shown = 0
        foreach ($f in $notIis) {
            if ($shown -ge 50) { $Summary.Add(("  ...and {0:N0} more .log files that are not IIS logs" -f ($notIis.Count - 50))); break }
            $Summary.Add(("  Not an IIS log: {0}" -f $f.RelPath))
            $shown++
        }
        foreach ($cfg in $configErrors) { $Summary.Add(("  Could not read IIS config: {0}" -f (Get-RelativePath $root $cfg.FullName))) }
        foreach ($d in $walk.SkippedLinks) { $Summary.Add(("  Link or junction not followed: {0}" -f (Get-RelativePath $root $d))) }
        foreach ($e in $walk.Errors) { $Summary.Add(("  Could not open: {0}" -f $e)) }
    }

    [IO.File]::WriteAllLines($txtPath, $Summary.ToArray(), (New-Object System.Text.UTF8Encoding($true)))

    Write-Host ''
    foreach ($line in $Summary) { Write-Host ('  ' + $line) }
    Write-Host ''
    Write-Host '  Done.' -ForegroundColor Green
    Write-Host ("  CSV:     {0}" -f $csvPath) -ForegroundColor Green
    Write-Host ("  Summary: {0}" -f $txtPath) -ForegroundColor Green
    Write-Host ''
}
catch {
    if ($script:StepPrefix) { Write-Host '' }
    if ($partialPath -and (Test-Path -LiteralPath $partialPath)) {
        Remove-Item -LiteralPath $partialPath -Force -ErrorAction SilentlyContinue
    }
    Write-Host ''
    Write-Host ("  iis2csv failed: {0}" -f $_.Exception.Message) -ForegroundColor Red
    Write-Host ''
    exit 1
}
