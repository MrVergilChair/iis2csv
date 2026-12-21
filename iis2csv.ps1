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

    [string]$OutputPath = (Get-Location -PSProvider FileSystem).ProviderPath,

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
$ToolVersion = '1.1.0'

# ---------------------------------------------------------------------------
# Parsing core (C# compiled at run time; C# 5 so Windows PowerShell 5.1 builds it)
# ---------------------------------------------------------------------------
$ParserSource = @'
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

namespace Iis2Csv
{
    public static class Info
    {
        public const string Version = "__VERSION__";
    }

    // A stretch of a log that is close to time order. Nearly every log is one
    // segment; logs joined together in the wrong order are several.
    public class Segment
    {
        public long FirstRow;
        public int MaxDisplacement;       // how far (in rows) IIS wrote a row out of time order
        public string MinKey;
    }

    public class LogFile
    {
        public string FullPath;
        public string RelPath;
        public string FolderName;
        public int Index;
        public string Kind = "Unknown";   // W3C, HTTPERR, NotIIS, Empty, Zeroed, Error
        public long AnsiLines;            // lines that are not valid UTF-8, read as Windows-1252
        public bool HeaderDate;           // no date field: date taken from the #Date line
        public long Rows;
        public long Bytes;
        public long NulLines;             // lines with NUL bytes in them
        public long NoFieldRows;          // data lines with no #Fields line above them
        public long UntimedRows;          // rows without a readable timestamp (includes NoFieldRows)
        public List<Segment> Segments = new List<Segment>();
        public string MinTime;
        public string MaxTime;
        public List<string> Fields = new List<string>();
        public Dictionary<string, bool> SiteIds = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        public string Error;
        public string ReadError;          // reading stopped partway through
    }

    public class SiteStat
    {
        public string SiteId;
        public string SiteName;
        public string Server;
        public long Rows;
        public string First;
        public string Last;
        public Dictionary<int, bool> Files = new Dictionary<int, bool>();
        public int FileCount { get { return Files.Count; } }
    }

    public static class Files
    {
        [StructLayout(LayoutKind.Sequential)]
        struct FileInfoByHandle
        {
            public uint Attributes, CreatedLow, CreatedHigh, AccessLow, AccessHigh, WriteLow, WriteHigh;
            public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct FindData
        {
            public uint Attributes, CreatedLow, CreatedHigh, AccessLow, AccessHigh, WriteLow, WriteHigh;
            public uint SizeHigh, SizeLow, ReparseTag, Reserved;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Name;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string ShortName;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint mode, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetFileInformationByHandle(SafeFileHandle h, out FileInfoByHandle info);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern uint GetFinalPathNameByHandleW(SafeFileHandle h, StringBuilder path, uint size, uint flags);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr FindFirstFileW(string name, out FindData data);
        [DllImport("kernel32.dll")]
        static extern bool FindClose(IntPtr h);

        // The form of a path that works past Windows' 260-character limit.
        public static string Long(string path)
        {
            if (path.StartsWith(@"\\?\", StringComparison.Ordinal)) return path;
            if (path.StartsWith(@"\\", StringComparison.Ordinal)) return @"\\?\UNC\" + path.Substring(2);
            return @"\\?\" + path;
        }

        // Only long paths need it; ordinary ones are left alone.
        public static string Safe(string path) { return path.Length >= 240 ? Long(path) : path; }

        public static string Parent(string path)
        {
            int i = path.LastIndexOf('\\');
            return i < 0 ? "" : path.Substring(0, i);
        }

        // Junctions and symbolic links, but not other special files such as
        // deduplicated or cloud-synced ones, which hold their own content.
        public static bool IsLink(string path)
        {
            if ((File.GetAttributes(Safe(path)) & FileAttributes.ReparsePoint) == 0) return false;
            FindData d;
            IntPtr h = FindFirstFileW(Long(path), out d);
            if (h == new IntPtr(-1)) return true;
            FindClose(h);
            return d.ReparseTag == 0xA000000C || d.ReparseTag == 0xA0000003;
        }

        // Identifies a folder whatever path it was reached by. Null if unknown.
        static string Identity(string path, StringBuilder final)
        {
            using (SafeFileHandle h = CreateFileW(path, 0, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero))
            {
                FileInfoByHandle i;
                if (h.IsInvalid || !GetFileInformationByHandle(h, out i)) return null;
                if (final != null)
                {
                    uint n = GetFinalPathNameByHandleW(h, final, (uint)final.Capacity, 0);
                    if (n == 0 || n >= final.Capacity) final.Length = 0;
                }
                if (i.IndexHigh == 0 && i.IndexLow == 0) return null;
                return i.Volume + "/" + i.IndexHigh + "/" + i.IndexLow + "/" + i.CreatedHigh + "/" + i.CreatedLow;
            }
        }

        // True if folder is root or below it, even through a junction, a subst
        // drive or a network path. folder does not have to exist yet.
        public static bool IsInside(string folder, string root)
        {
            string rootId = Identity(Long(root), null);
            if (rootId == null) return false;
            string p = folder;
            while (p.Length > 0 && !Directory.Exists(p)) p = Parent(p);
            if (p.Length == 0) return false;
            if (p.EndsWith(":", StringComparison.Ordinal)) p += "\\";
            StringBuilder final = new StringBuilder(32768);
            if (Identity(Long(p), final) == rootId) return true;
            string at = final.Length > 0 ? final.ToString() : Long(p);
            for (at = Parent(at); at.Length > 4; at = Parent(at))
                if (Identity(at.EndsWith(":", StringComparison.Ordinal) ? at + "\\" : at, null) == rootId) return true;
            return false;
        }
    }

    public class WalkResult
    {
        public List<string> Logs = new List<string>();
        public List<string> Configs = new List<string>();
        public List<string> Errors = new List<string>();
        public List<string> SkippedLinks = new List<string>();
        public List<string> OtherNames = new List<string>();   // named like an IIS log, but not .log
    }

    // Folder walk that does not follow junctions or symbolic links: on a
    // mounted image those point back into the analyst's own drive.
    public static class Walker
    {
        static readonly Regex LogName = new Regex(@"^(u_)?(ex|in|nc)\d{4,}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        static string[] List(string dir, bool folders)
        {
            string[] r = folders ? Directory.GetDirectories(Files.Long(dir)) : Directory.GetFiles(Files.Long(dir));
            string at = dir.EndsWith("\\", StringComparison.Ordinal) ? dir : dir + "\\";
            for (int i = 0; i < r.Length; i++) r[i] = at + r[i].Substring(r[i].LastIndexOf('\\') + 1);
            return r;
        }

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
                    files = List(dir, false);
                    dirs = List(dir, true);
                }
                catch (Exception e)
                {
                    res.Errors.Add(dir + "  (" + e.Message + ")");
                    continue;
                }
                foreach (string f in files)
                {
                    string name = f.Substring(f.LastIndexOf('\\') + 1);
                    bool log = name.EndsWith(".log", StringComparison.OrdinalIgnoreCase);
                    bool config = name.Equals("applicationHost.config", StringComparison.OrdinalIgnoreCase);
                    if (!log && !config)
                    {
                        if (LogName.IsMatch(name)) res.OtherNames.Add(f);
                        continue;
                    }
                    if (IsLink(f, res)) continue;
                    (log ? res.Logs : res.Configs).Add(f);
                }
                foreach (string d in dirs) if (!IsLink(d, res)) stack.Push(d);
            }
            res.Logs.Sort(StringComparer.OrdinalIgnoreCase);
            return res;
        }

        // Links are listed, not followed. Anything unreadable is listed too.
        static bool IsLink(string path, WalkResult res)
        {
            try
            {
                if (!Files.IsLink(path)) return false;
                res.SkippedLinks.Add(path);
            }
            catch (Exception e) { res.Errors.Add(path + "  (" + e.Message + ")"); }
            return true;
        }
    }

    internal static class Util
    {
        public static readonly Encoding Latin1 = Encoding.GetEncoding(28591);
        public static readonly Encoding Utf8 = new UTF8Encoding(false);
        public static readonly Encoding Ansi = Encoding.GetEncoding(1252);

        static readonly string[] Directives = new string[]
        {
            "#Software:", "#Version:", "#Date:", "#Fields:", "#Start-Date:", "#End-Date:", "#Remark:"
        };

        // Any other line starting with # is not something IIS writes: it may be
        // a log line someone commented out, so it is kept as a row.
        public static bool IsDirective(string line)
        {
            foreach (string d in Directives) if (line.StartsWith(d, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        public static string[] FieldNames(string fieldsLine)
        {
            return fieldsLine.Substring(8).Split(new char[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
        }

        // Value number idx of count. The last one takes any extra values, as in the CSV.
        public static string Token(string line, int idx, int count)
        {
            if (idx < 0) return null;
            int start = 0;
            for (int i = 0; i < idx; i++)
            {
                start = line.IndexOf(' ', start);
                if (start < 0) return null;
                start++;
            }
            int end = idx == count - 1 ? -1 : line.IndexOf(' ', start);
            if (end < 0) end = line.Length;
            return line.Substring(start, end - start);
        }

        // The site a row belongs to: s-sitename, or the log's folder name.
        public static string SiteId(string logged, string folder)
        {
            return string.IsNullOrEmpty(logged) || logged == "-" ? folder : logged;
        }

        public static bool IsUtf8(byte[] b)
        {
            int i = 0;
            while (i < b.Length)
            {
                int c = b[i], n;
                if (c < 0x80) { i++; continue; }
                if (c >= 0xC2 && c <= 0xDF) n = 1;
                else if (c >= 0xE0 && c <= 0xEF) n = 2;
                else if (c >= 0xF0 && c <= 0xF4) n = 3;
                else return false;
                if (i + n >= b.Length) return false;
                int c1 = b[i + 1];
                if ((c == 0xE0 && c1 < 0xA0) || (c == 0xED && c1 > 0x9F) || (c == 0xF0 && c1 < 0x90) || (c == 0xF4 && c1 > 0x8F)) return false;
                for (int k = 1; k <= n; k++) if ((b[i + k] & 0xC0) != 0x80) return false;
                i += n + 1;
            }
            return true;
        }
    }

    // Reads a log line by line. Each line is decoded on its own (UTF-8, or
    // Windows-1252 if it is not valid UTF-8), so one request with stray bytes
    // does not change how the rest of the file reads.
    internal class LogReader : IDisposable
    {
        readonly StreamReader r;
        readonly bool utf16;
        static readonly Regex NewRow = new Regex(@"^(\d{4}-\d\d-\d\d |\d\d:\d\d:\d\d |#[A-Z][a-z]+)", RegexOptions.CultureInvariant);
        readonly Queue<string> parts = new Queue<string>();
        public bool LastWasAnsi;
        public bool LastHadNul;
        public long LineNo;

        public LogReader(string path)
        {
            // ReadWrite|Delete sharing lets us read a log IIS still has open.
            FileStream fs = new FileStream(Files.Safe(path), FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete, 1 << 16, FileOptions.SequentialScan);
            try
            {
                byte[] b = new byte[3];
                int n = 0, got;
                while (n < 3 && (got = fs.Read(b, n, 3 - n)) > 0) n += got;
                Encoding enc = Util.Latin1;
                int skip = 0;
                if (n == 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF) skip = 3;
                else if (n >= 2 && b[0] == 0xFF && b[1] == 0xFE) { enc = Encoding.Unicode; skip = 2; utf16 = true; }
                else if (n >= 2 && b[0] == 0xFE && b[1] == 0xFF) { enc = Encoding.BigEndianUnicode; skip = 2; utf16 = true; }
                fs.Position = skip;
                r = new StreamReader(fs, enc, false, 1 << 16);
            }
            catch { fs.Dispose(); throw; }
        }

        // The next line, or null at the end. A crash or power loss can leave a run
        // of NUL bytes with a half-written row before it and a new row after it
        // on the same line; those come back as separate lines with one number.
        public string ReadLine()
        {
            LastWasAnsi = false;
            LastHadNul = false;
            if (parts.Count > 0) return Decode(parts.Dequeue());
            string line = r.ReadLine();
            if (line == null) return null;
            LineNo++;
            if (line.IndexOf('\0') >= 0)
            {
                LastHadNul = true;
                SplitAtGaps(line.Trim('\0'));
                if (parts.Count == 0) return "";
                line = parts.Dequeue();
            }
            return Decode(line);
        }

        // Cut only where the text after the NUL bytes starts a new row or header;
        // a NUL inside a value stays where it is.
        void SplitAtGaps(string line)
        {
            int start = 0, i = 0;
            while ((i = line.IndexOf('\0', i)) >= 0)
            {
                int end = i;
                while (end < line.Length && line[end] == '\0') end++;
                if (NewRow.IsMatch(line.Substring(end, Math.Min(12, line.Length - end))))
                {
                    if (i > start) parts.Enqueue(line.Substring(start, i - start));
                    start = end;
                }
                i = end;
            }
            if (start < line.Length) parts.Enqueue(line.Substring(start));
        }

        string Decode(string line)
        {
            if (!utf16)
            {
                int i = 0;
                while (i < line.Length && line[i] < 0x80) i++;
                if (i < line.Length)
                {
                    byte[] b = Util.Latin1.GetBytes(line);
                    LastWasAnsi = !Util.IsUtf8(b);
                    line = (LastWasAnsi ? Util.Ansi : Util.Utf8).GetString(b);
                }
            }
            // A byte-order mark in the middle of a file comes from joining logs.
            return line.Length > 0 && line[0] == '\uFEFF' ? line.Substring(1) : line;
        }

        public void Dispose() { r.Dispose(); }
    }

    // Works out each row's timestamp. Both passes use it, so they always agree.
    internal class RowClock
    {
        string headerDate;       // from "#Date:", for logs with no date field
        int prev = -1;           // latest time of day seen on headerDate, in seconds
        public string Shown;     // what goes in the Timestamp column
        public string Key = "";  // sortable "yyyy-MM-dd HH:mm:ss"
        public string EndKey = "";   // the same, or the end of the day when only the date is known
        public bool Timed;       // false: unreadable, so the row stays next to the row above it
        public bool FromHeader;

        static bool Digits(string s, int len, char sep, int a, int b)
        {
            if (s == null || s.Length != len) return false;
            for (int i = 0; i < len; i++)
            {
                if (i == a || i == b) { if (s[i] != sep) return false; }
                else if (s[i] < '0' || s[i] > '9') return false;
            }
            return true;
        }
        static bool IsDate(string s) { return Digits(s, 10, '-', 4, 7); }
        static bool IsTime(string s) { return Digits(s, 8, ':', 2, 5); }

        public void Directive(string line)
        {
            if (!line.StartsWith("#Date:", StringComparison.OrdinalIgnoreCase)) return;
            string d = line.Substring(6).Trim();
            if (d.Length < 10 || !IsDate(d.Substring(0, 10))) return;
            headerDate = d.Substring(0, 10);
            prev = d.Length >= 19 && IsTime(d.Substring(11, 8)) ? Seconds(d.Substring(11, 8)) : -1;
        }

        static string AddDay(string date, int n)
        {
            DateTime d;
            if (!DateTime.TryParseExact(date, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out d)) return date;
            if ((n > 0 && d.Year == 9999) || (n < 0 && d.Year == 1)) return date;
            return d.AddDays(n).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        }

        public void Read(bool hasDate, bool hasTime, string date, string time)
        {
            FromHeader = false;
            if (!hasDate && hasTime && headerDate != null && IsTime(time))
            {
                int t = Seconds(time);
                date = headerDate;
                if (prev >= 0 && t - prev < -300)
                {
                    // The time of day went back: the log ran past midnight.
                    date = headerDate = AddDay(headerDate, 1);
                    prev = t;
                }
                else if (prev >= 0 && prev < 60 && t >= 86340) date = AddDay(headerDate, -1);   // finished just before midnight, written after
                else if (t > prev) prev = t;
                hasDate = true;
                FromHeader = true;
            }
            Shown = date == null ? (time ?? "") : (time == null ? date : date + " " + time);
            Timed = hasDate && IsDate(date) && (!hasTime || IsTime(time));
            if (!Timed) return;          // Key stays that of the row above
            Key = hasTime ? Shown : date + " 00:00:00";
            EndKey = hasTime ? Shown : date + " 23:59:59";
        }

        static int Two(string t, int i) { return (t[i] - '0') * 10 + (t[i + 1] - '0'); }
        static int Seconds(string t) { return Two(t, 0) * 3600 + Two(t, 3) * 60 + Two(t, 6); }
    }

    // ---- Site names -------------------------------------------------------

    public class SiteChange
    {
        public string Server, SiteId, Kind, OldName, NewName;
        public string After, By;          // null when the config copies have no usable dates
    }

    // The names one site ID has had, and from when.
    public class SiteTimeline
    {
        public readonly List<string> From = new List<string>();
        public readonly List<string> Names = new List<string>();
        public string Latest = "";
        public string Note;               // set when the name changed
        public string NotBefore;          // the config did not have this site yet at this time
        public string NotBeforeNote;

        public string NameAt(string key, bool timed, out string note)
        {
            note = Note;
            if (Names.Count == 0) return Latest;
            if (timed && NotBefore != null && string.CompareOrdinal(key, NotBefore) < 0) { note = NotBeforeNote; return ""; }
            int i = Names.Count - 1;
            while (i > 0 && string.CompareOrdinal(key, From[i]) < 0) i--;
            return Names[i];
        }
    }

    public class ConfigCopy
    {
        public string Path, TimeKey;
        public DateTime Utc;
        public long Number;               // from CFGHISTORY_<n>, or long.MaxValue
        public string Folder;             // the folder holding the CFGHISTORY folders
        public int Rank;                  // 0 other backup, 1 history, 2 the live config
        public Dictionary<string, string> Sites = new Dictionary<string, string>(StringComparer.Ordinal);
    }

    public class ConfigGroup
    {
        public string Server;
        public string Label;              // the server's folder, as shown in the summary
        public string[] Segs;
        public bool Dated = true;
        public List<ConfigCopy> Copies = new List<ConfigCopy>();
        public Dictionary<string, SiteTimeline> Sites = new Dictionary<string, SiteTimeline>(StringComparer.Ordinal);
    }

    public class SiteRef
    {
        public SiteTimeline Timeline;     // null: name not known
        public string Server = "";
        public string Label = "";
    }

    // Site names over time, from every applicationHost.config copy, kept apart
    // per server so two servers' "site 2" are never mixed up.
    public class SiteIndex
    {
        static readonly Regex SiteFolder = new Regex(@"^(W3SVC|FTPSVC)(\d+)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        static readonly Regex History = new Regex(@"^CFGHISTORY_(\d+)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        static readonly Regex Drive = new Regex(@"^([C-Z]|(%5C%5C\.%5C)?[A-Z](:|\$|%3A|_))$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        public readonly List<ConfigGroup> Groups = new List<ConfigGroup>();
        public readonly List<SiteChange> Changes = new List<SiteChange>();
        int logServers;      // servers the log paths themselves point to
        bool lend;           // the only config copies sit apart from the only logs

        static bool Same(string a, string b) { return string.Equals(a, b, StringComparison.OrdinalIgnoreCase); }

        static string[] Split(string path)
        {
            return path.Split(new char[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries);
        }

        static string[] Take(string[] s, int n)
        {
            // "Host1\C" and "Host1\D" are the same server.
            if (n > 0 && Drive.IsMatch(s[n - 1])) n--;
            string[] r = new string[n];
            Array.Copy(s, r, n);
            return r;
        }

        // The folder that stands for the server a config copy came from.
        static string[] ServerOfConfig(string path, out long number)
        {
            string[] s = Split(path);
            int n = s.Length - 1;                       // folders only
            number = long.MaxValue;
            Match m = n > 0 ? History.Match(s[n - 1]) : null;
            if (m != null && m.Success)
            {
                if (!long.TryParse(m.Groups[1].Value, out number)) number = long.MaxValue;
                n--;
                if (n > 0 && Same(s[n - 1], "history"))
                {
                    n--;
                    if (n > 0 && Same(s[n - 1], "inetpub")) n--;
                    return Take(s, n);
                }
                // A custom history folder: the server is whatever holds its drive.
                for (int i = n - 1; i >= 0; i--) if (Drive.IsMatch(s[i])) return Take(s, i + 1);
                return Take(s, n);
            }
            bool found = false;
            for (int i = n - 1; i >= 0 && !found; i--)
            {
                if (!Same(s[i], "inetsrv")) continue;
                found = true;
                n = i;
                if (n > 0 && (Same(s[n - 1], "System32") || Same(s[n - 1], "SysWOW64") || Same(s[n - 1], "Sysnative")))
                {
                    n--;
                    if (n > 0) n--;                     // the Windows folder
                }
            }
            if (!found && n > 0 && Same(s[n - 1], "config")) n--;
            return Take(s, n);
        }

        // Same for a log, when its path says so (null when it does not).
        static string[] ServerOfLog(string path)
        {
            string[] s = Split(path);
            for (int i = s.Length - 2; i >= 0; i--)
                if (Same(s[i], "inetpub")) return Take(s, i);
            return null;
        }

        static string KeyOf(string[] segs) { return string.Join("\\", segs).ToLowerInvariant(); }

        public void Add(string path, DateTime utc, string[] ids, string[] names)
        {
            ConfigCopy c = new ConfigCopy();
            c.Path = path;
            c.Utc = utc;
            c.TimeKey = utc.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
            for (int i = 0; i < ids.Length; i++) c.Sites[ids[i]] = names[i];
            string[] segs = ServerOfConfig(path, out c.Number);
            string dir = Files.Parent(path);
            c.Folder = Files.Parent(dir);
            c.Rank = c.Number != long.MaxValue ? 1 : dir.EndsWith("\\inetsrv\\config", StringComparison.OrdinalIgnoreCase) ? 2 : 0;
            string key = KeyOf(segs);
            ConfigGroup g = null;
            foreach (ConfigGroup x in Groups) if (KeyOf(x.Segs) == key) g = x;
            if (g == null) { g = new ConfigGroup(); g.Segs = segs; g.Server = string.Join("\\", segs); Groups.Add(g); }
            g.Copies.Add(c);
        }

        static bool SameSites(ConfigCopy a, ConfigCopy b)
        {
            if (a.Sites.Count != b.Sites.Count) return false;
            foreach (KeyValuePair<string, string> kv in a.Sites)
            {
                string n;
                if (!b.Sites.TryGetValue(kv.Key, out n) || n != kv.Value) return false;
            }
            return true;
        }

        // A collection tool can stamp every copy with the time it was collected.
        // Only believe the dates if they fit how IIS makes these copies: numbered
        // in time order, and no more than one every two minutes.
        static bool DatesUsable(List<ConfigCopy> c)
        {
            Dictionary<string, List<ConfigCopy>> byFolder = new Dictionary<string, List<ConfigCopy>>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < c.Count; i++)
            {
                if (i > 0 && (c[i].Utc - c[i - 1].Utc).TotalSeconds < 10 && !SameSites(c[i], c[i - 1])) return false;
                if (c[i].Rank != 1) continue;
                List<ConfigCopy> h;
                if (!byFolder.TryGetValue(c[i].Folder, out h)) byFolder[c[i].Folder] = h = new List<ConfigCopy>();
                if (h.Count > 0 && c[i].Number < h[h.Count - 1].Number) return false;
                h.Add(c[i]);
            }
            foreach (List<ConfigCopy> h in byFolder.Values)
                if (h.Count > 1 && (h[h.Count - 1].Utc - h[0].Utc).TotalSeconds < Math.Max(30, (h.Count - 2) * 60)) return false;
            return true;
        }

        public void Build(List<LogFile> files, string root)
        {
            int rootSegs = Split(root).Length;
            foreach (ConfigGroup g in Groups)
                g.Label = g.Segs.Length > rootSegs ? string.Join("\\", g.Segs, rootSegs, g.Segs.Length - rootSegs) : "input folder";

            Dictionary<string, bool> servers = new Dictionary<string, bool>();
            bool owned = false;
            foreach (LogFile f in files)
            {
                if (f.Kind != "W3C") continue;
                string[] s = ServerOfLog(f.FullPath);
                if (s != null) servers[KeyOf(s)] = true;
                if (GroupFor(f.FullPath) != null) owned = true;
            }
            logServers = servers.Count;
            // Only a loose copy (say, exported on its own); one still in its Windows
            // or history folder says which server it is from, and it is not this one.
            lend = Groups.Count == 1 && !owned && logServers <= 1;
            if (lend)
                foreach (ConfigCopy c in Groups[0].Copies)
                    if (c.Rank != 0 || c.Path.IndexOf("\\inetsrv\\", StringComparison.OrdinalIgnoreCase) >= 0) lend = false;

            foreach (ConfigGroup g in Groups)
            {
                g.Copies.Sort(delegate (ConfigCopy a, ConfigCopy b)
                {
                    int r = a.Utc.CompareTo(b.Utc);
                    if (r == 0) r = a.Number.CompareTo(b.Number);
                    return r != 0 ? r : string.CompareOrdinal(a.Path, b.Path);
                });
                g.Dated = DatesUsable(g.Copies);
                if (!g.Dated)
                    g.Copies.Sort(delegate (ConfigCopy a, ConfigCopy b)
                    {
                        int r = a.Rank.CompareTo(b.Rank);
                        if (r == 0) r = a.Number.CompareTo(b.Number);
                        if (r == 0) r = a.Utc.CompareTo(b.Utc);
                        return r != 0 ? r : string.CompareOrdinal(a.Path, b.Path);
                    });

                List<string> ids = new List<string>();
                foreach (ConfigCopy c in g.Copies)
                    foreach (string id in c.Sites.Keys)
                        if (!g.Sites.ContainsKey(id)) { g.Sites[id] = null; ids.Add(id); }
                ids.Sort(delegate (string a, string b)
                {
                    int r = a.Length.CompareTo(b.Length);
                    return r != 0 ? r : string.CompareOrdinal(a, b);
                });
                foreach (string id in ids) g.Sites[id] = BuildSite(g, id);
            }
        }

        SiteTimeline BuildSite(ConfigGroup g, string id)
        {
            SiteTimeline t = new SiteTimeline();
            bool reused = false, wasThere = false;
            string name = null;
            for (int i = 0; i < g.Copies.Count; i++)
            {
                string now;
                bool there = g.Copies[i].Sites.TryGetValue(id, out now);
                if (there && !wasThere && i > 0) AddChange(g, id, "created", null, now, i);
                if (!there && wasThere) AddChange(g, id, "removed", name, null, i);
                if (there && wasThere && now != name) AddChange(g, id, "renamed", name, now, i);
                if (there && now != name)
                {
                    if (name != null && !wasThere) reused = true;
                    // A reused ID belongs to the new site from when the old one was gone.
                    t.From.Add(name == null ? "" : g.Copies[wasThere ? i : i - 1].TimeKey);
                    t.Names.Add(now);
                    if (name == null && i > 0 && g.Dated)
                    {
                        t.NotBefore = g.Copies[i - 1].TimeKey;
                        t.NotBeforeNote = "Site ID " + id + " was not in the config at " + t.NotBefore + "; this row is from an earlier site with the same ID";
                    }
                    name = now;
                }
                wasThere = there;
            }
            t.Latest = name ?? "";
            if (t.Names.Count > 1)
            {
                t.Note = (reused ? "ID reused" : "Renamed") + (g.Dated ? "" : " (date unknown)") + ": \"" + string.Join("\" -> \"", t.Names.ToArray()) + "\"";
                if (!g.Dated) { t.From.Clear(); t.Names.Clear(); }
            }
            return t;
        }

        void AddChange(ConfigGroup g, string id, string kind, string oldName, string newName, int i)
        {
            SiteChange c = new SiteChange();
            c.Server = g.Label; c.SiteId = id; c.Kind = kind; c.OldName = oldName; c.NewName = newName;
            if (g.Dated) { c.After = g.Copies[i - 1].TimeKey; c.By = g.Copies[i].TimeKey; }
            Changes.Add(c);
        }

        // Which server's config a log belongs to. Null when it is not clear: a
        // missing name is better than another server's.
        ConfigGroup GroupFor(string logPath)
        {
            string[] server = ServerOfLog(logPath);
            ConfigGroup best = null;
            if (server != null)
            {
                string key = KeyOf(server);
                foreach (ConfigGroup g in Groups) if (KeyOf(g.Segs) == key) best = g;
            }
            else
            {
                // The path does not say, so use the closest server folder around it.
                string[] s = Split(logPath);
                foreach (ConfigGroup g in Groups)
                {
                    int n = 0;
                    while (n < g.Segs.Length && n < s.Length - 1 && Same(g.Segs[n], s[n])) n++;
                    if (n == g.Segs.Length && (best == null || n > best.Segs.Length)) best = g;
                }
            }
            return best ?? (lend ? Groups[0] : null);
        }

        // Only W3SVC<n> / FTPSVC<n> map to IIS site <n>.
        public SiteRef Find(string logPath, string siteId)
        {
            SiteRef r = new SiteRef();
            ConfigGroup g = GroupFor(logPath);
            if (g == null) return r;
            r.Server = g.Server.Length == 0 ? "?" : g.Server;
            r.Label = g.Label;
            Match m = SiteFolder.Match(siteId);
            if (m.Success) g.Sites.TryGetValue(m.Groups[2].Value, out r.Timeline);
            return r;
        }

        public bool NeedsNote(LogFile f)
        {
            foreach (string id in f.SiteIds.Keys)
            {
                SiteTimeline t = Find(f.FullPath, id).Timeline;
                if (t == null) continue;
                if (t.Note != null) return true;
                if (t.NotBefore != null && f.MinTime.Length > 0 && string.CompareOrdinal(f.MinTime, t.NotBefore) < 0) return true;
            }
            return false;
        }
    }

    public static class Scanner
    {
        public const int MaxLookahead = 100000;
        const int MaxSegments = 50;

        // Pass 1: identify the file and record its fields, row count, time
        // range and how far out of time order IIS wrote it.
        public static void Scan(LogFile f)
        {
            try
            {
                f.Bytes = new FileInfo(Files.Safe(f.FullPath)).Length;
                ScanLines(f);
            }
            catch (Exception e)
            {
                // Keep what could be read before a bad spot on the disk.
                if (e is IOException && f.Kind == "W3C" && f.Rows > 0) f.ReadError = e.Message;
                else { f.Kind = "Error"; f.Error = e.Message; }
            }
            if (f.MinTime == null) f.MinTime = "";
            if (f.MaxTime == null) f.MaxTime = "";
        }

        static void ScanLines(LogFile f)
        {
            Dictionary<string, bool> seen = new Dictionary<string, bool>(StringComparer.Ordinal);
            int dateIdx = -1, timeIdx = -1, siteIdx = -1, count = 0;
            long earlyComments = 0;
            RowClock clock = new RowClock();
            string lastSite = null;
            bool anyText = false, inHeader = true, isIis = false, isHttpApi = false, haveFields = false;
            // Running maxima of the timestamps, for measuring out-of-order rows.
            List<string> maxKeys = new List<string>();
            List<long> maxRows = new List<long>();
            Segment seg = null;

            using (LogReader r = new LogReader(f.FullPath))
            {
                string line;
                while ((line = r.ReadLine()) != null)
                {
                    if (r.LastHadNul) f.NulLines++;
                    if (line.Length == 0) continue;
                    anyText = true;
                    if (r.LastWasAnsi) f.AnsiLines++;
                    bool directive = line[0] == '#' && Util.IsDirective(line);
                    bool comment = line[0] == '#' && !directive;
                    if (comment && inHeader && !isIis) { earlyComments++; continue; }
                    if (directive)
                    {
                        clock.Directive(line);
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
                            siteIdx = Array.IndexOf(names, "s-sitename");
                            count = names.Length;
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
                        f.Rows += earlyComments;
                        f.UntimedRows += earlyComments;
                    }

                    string site = haveFields && !comment && siteIdx >= 0 ? Util.Token(line, siteIdx, count) : null;
                    if (lastSite == null || site != lastSite)
                    {
                        f.SiteIds[Util.SiteId(site, f.FolderName)] = true;
                        lastSite = site;
                    }
                    if (seg == null) { seg = new Segment(); f.Segments.Add(seg); }
                    if (comment || !haveFields)
                    {
                        if (!comment) f.NoFieldRows++;
                        f.UntimedRows++;
                    }
                    else clock.Read(dateIdx >= 0, timeIdx >= 0, Util.Token(line, dateIdx, count), Util.Token(line, timeIdx, count));
                    string key = clock.Key;
                    if (!comment && haveFields)
                    {
                        if (clock.FromHeader) f.HeaderDate = true;
                        if (!clock.Timed) f.UntimedRows++;
                    }
                    if (!comment && haveFields && clock.Timed)
                    {
                        if (f.MinTime == null || string.CompareOrdinal(key, f.MinTime) < 0) f.MinTime = key;
                        if (f.MaxTime == null || string.CompareOrdinal(clock.EndKey, f.MaxTime) > 0) f.MaxTime = clock.EndKey;
                    }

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
                        if (d >= MaxLookahead && f.Segments.Count < MaxSegments)
                        {
                            // Too far back to buffer: start a new segment here.
                            seg = new Segment();
                            seg.FirstRow = f.Rows;
                            f.Segments.Add(seg);
                            maxKeys.Clear(); maxRows.Clear();
                            maxKeys.Add(key); maxRows.Add(f.Rows);
                        }
                        else if (d > seg.MaxDisplacement) seg.MaxDisplacement = (int)Math.Min(d, int.MaxValue);
                    }
                    if (seg.MinKey == null || string.CompareOrdinal(key, seg.MinKey) < 0) seg.MinKey = key;
                    f.Rows++;
                }
            }

            if (inHeader)
            {
                // Headers only, or nothing readable at all.
                if (!anyText) f.Kind = f.Bytes == 0 ? "Empty" : "Zeroed";
                else if (isHttpApi) f.Kind = "HTTPERR";
                else if (isIis)
                {
                    f.Kind = "W3C";
                    if (earlyComments > 0)
                    {
                        // Nothing but commented-out lines: still rows.
                        f.Rows = f.UntimedRows = earlyComments;
                        f.Segments.Add(new Segment());
                        f.SiteIds[f.FolderName] = true;
                    }
                }
                else f.Kind = "NotIIS";
            }
        }
    }

    // The columns of one #Fields line, and where each lands in the CSV.
    internal class FieldSet
    {
        public string[] Fields;
        public int[] OutCol;
        public int DateIdx, TimeIdx, SiteIdx, StatusIdx, MethodIdx, ClientIpIdx;
        public bool IsFtp;
        public List<int> NoColumn = new List<int>();   // values with no column of their own
    }

    internal class Record
    {
        public string Key;      // sort key
        public string Shown;    // Timestamp column
        public string EndKey;   // end of the time the row could be from
        public bool Timed;
        public bool Comment;    // the line starts with # but is not an IIS header line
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
        public LogReader Reader;
        public readonly RowClock Clock = new RowClock();
        public string SiteId;   // the last row's site, and its name lookup
        public SiteRef Site;
        public bool Opened;
        public bool Eof;
        public string Key;
        public int SegmentNo;
        public int Lookahead;
        public long NextRow, EndRow = long.MaxValue;   // rows of the file this cursor covers
        public long RowsRead;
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
        static readonly FieldSet NoFields = new FieldSet
        {
            Fields = new string[0], OutCol = new int[0],
            DateIdx = -1, TimeIdx = -1, SiteIdx = -1, StatusIdx = -1, MethodIdx = -1, ClientIpIdx = -1
        };

        readonly List<Cursor> heap = new List<Cursor>();
        readonly List<Cursor> all = new List<Cursor>();
        readonly Dictionary<string, int> colOf = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        readonly SiteIndex siteIndex;
        readonly Dictionary<string, bool> clientIps = new Dictionary<string, bool>(StringComparer.Ordinal);
        readonly StreamWriter w;
        readonly string[] row;
        readonly int statusMeaningCol = -1, siteNoteCol = -1, sourceCol, lineCol, noteCol;

        public readonly List<string> Headers = new List<string>();
        public readonly List<string[]> ColumnMap = new List<string[]>();
        public readonly Dictionary<string, SiteStat> Sites = new Dictionary<string, SiteStat>(StringComparer.OrdinalIgnoreCase);
        public readonly Dictionary<string, long> StatusCounts = new Dictionary<string, long>(StringComparer.Ordinal);
        public readonly Dictionary<string, long> MethodCounts = new Dictionary<string, long>(StringComparer.Ordinal);
        public readonly Dictionary<string, long> FtpStatusCounts = new Dictionary<string, long>(StringComparer.Ordinal);
        public readonly Dictionary<string, long> FtpCommandCounts = new Dictionary<string, long>(StringComparer.Ordinal);
        public readonly Dictionary<string, long> MailStatusCounts = new Dictionary<string, long>(StringComparer.Ordinal);
        public readonly Dictionary<string, long> MailCommandCounts = new Dictionary<string, long>(StringComparer.Ordinal);
        public long RowsWritten;
        public long NotedRows;
        public long NoFieldRows;
        public long CommentRows;  // lines starting with # that IIS did not write
        public long UntimedRows;  // timestamp could not be read (not counting NoFieldRows)
        public long OutOfOrderRows;
        public long RowsBefore;   // left out by -From
        public long RowsAfter;    // left out by -To
        public long Processed { get { return RowsWritten + RowsBefore + RowsAfter; } }
        readonly string fromKey;     // inclusive, or null
        readonly string toKeyExcl;   // exclusive, or null
        public string First;
        public string Last;
        public int UniqueClientIps { get { return clientIps.Count; } }

        public Merger(List<LogFile> files, string[] fieldOrder, SiteIndex sites, string outPath,
                      string fromKeyInclusive, string toKeyExclusive)
        {
            siteIndex = sites;
            fromKey = string.IsNullOrEmpty(fromKeyInclusive) ? null : fromKeyInclusive;
            toKeyExcl = string.IsNullOrEmpty(toKeyExclusive) ? null : toKeyExclusive;

            AddColumn("Timestamp (UTC)", "date + time");
            AddColumn("Site ID", "s-sitename (or the log folder name)");
            AddColumn("Site Name", "applicationHost.config");
            foreach (LogFile lf in files)
            {
                // Only when a site in these logs changed name.
                if (lf.Kind != "W3C" || lf.Rows == 0 || !siteIndex.NeedsNote(lf)) continue;
                siteNoteCol = Headers.Count;
                AddColumn("Site Name Note", "added: only set for a site whose name changed");
                break;
            }
            foreach (string f in OrderFields(fieldOrder))
            {
                if (f == "date" || f == "time" || f == "s-sitename" || colOf.ContainsKey(f)) continue;
                string header;
                if (!Friendly.TryGetValue(f, out header)) header = f;
                if (HasHeader(header)) header = f + " (custom field)";
                for (int n = 2; HasHeader(header); n++) header = f + " (custom field " + n + ")";
                colOf[f] = Headers.Count;
                AddColumn(header, f);
                if (f.Equals("sc-status", StringComparison.OrdinalIgnoreCase))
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
                if (lf.UntimedRows == 0 && lf.MaxTime.Length > 0)
                {
                    if (fromKey != null && string.CompareOrdinal(lf.MaxTime, fromKey) < 0) { RowsBefore += lf.Rows; continue; }
                    if (toKeyExcl != null && string.CompareOrdinal(lf.MinTime, toKeyExcl) >= 0) { RowsAfter += lf.Rows; continue; }
                }
                for (int i = 0; i < lf.Segments.Count; i++)
                {
                    Cursor c = new Cursor();
                    c.File = lf;
                    c.SegmentNo = i;
                    c.NextRow = lf.Segments[i].FirstRow;
                    if (i + 1 < lf.Segments.Count) c.EndRow = lf.Segments[i + 1].FirstRow;
                    c.Lookahead = (int)Math.Min(Scanner.MaxLookahead, (long)lf.Segments[i].MaxDisplacement * 2 + 16);
                    c.Key = lf.Segments[i].MinKey ?? "";
                    all.Add(c);
                    Heap.Push(heap, c, CompareCursor);
                }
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

        bool HasHeader(string h)
        {
            foreach (string x in Headers) if (x.Equals(h, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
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
                    try { c.Reader = new LogReader(c.File.FullPath); }
                    catch (Exception e) { Stopped(c, e); }
                }
                else
                {
                    Record rec = Heap.Pop(c.Buffer, CompareRecord);
                    // Rows with no readable timestamp are always kept.
                    if (fromKey != null && rec.Timed && string.CompareOrdinal(rec.EndKey, fromKey) < 0) RowsBefore++;
                    else if (toKeyExcl != null && rec.Timed && string.CompareOrdinal(rec.Key, toKeyExcl) >= 0) RowsAfter++;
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
            int size = c.Lookahead;
            while (!c.Eof && c.Buffer.Count < size)
            {
                Record r = null;
                bool failed = false;
                try { r = ReadRecord(c); }
                catch (IOException e) { Stopped(c, e); failed = true; }
                catch (UnauthorizedAccessException e) { Stopped(c, e); failed = true; }
                // Read to the end this time, so nothing is missing after all.
                if (r == null && !failed && c.EndRow == long.MaxValue) c.File.ReadError = null;
                if (r == null) { c.Eof = true; break; }
                Heap.Push(c.Buffer, r, CompareRecord);
            }
        }

        // One unreadable log must not lose the others; the summary reports it.
        static void Stopped(Cursor c, Exception e)
        {
            c.Eof = true;
            c.File.ReadError = e.Message;
        }

        // The next row of this cursor's segment. Earlier rows are read past, not
        // skipped, so the field list and clock are right when it starts.
        Record ReadRecord(Cursor c)
        {
            while (c.RowsRead < c.EndRow)
            {
                Record r = ParseRow(c);
                if (r == null) return null;
                if (c.RowsRead++ >= c.NextRow) return r;
            }
            return null;
        }

        Record ParseRow(Cursor c)
        {
            string line;
            while ((line = c.Reader.ReadLine()) != null)
            {
                if (line.Length == 0) continue;
                if (line[0] == '#' && Util.IsDirective(line))
                {
                    c.Clock.Directive(line);
                    if (line.StartsWith("#Fields:", StringComparison.Ordinal)) c.Set = MakeFieldSet(Util.FieldNames(line));
                    continue;
                }

                Record rec = new Record();
                rec.LineNo = c.Reader.LineNo;
                rec.Comment = line[0] == '#';
                if (c.Set == null || rec.Comment)
                {
                    // Not splittable into columns: keep the whole line in Parse Note.
                    rec.Set = NoFields;
                    rec.Values = new string[0];
                    rec.Key = c.Clock.Key;
                    rec.Shown = "";
                    rec.Note = (rec.Comment ? "Line starts with # but is not an IIS header line (commented out?). Raw line: "
                                            : "No #Fields header above this line. Raw line: ") + line;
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
                c.Clock.Read(c.Set.DateIdx >= 0, c.Set.TimeIdx >= 0,
                             c.Set.DateIdx >= 0 ? v[c.Set.DateIdx] : null, c.Set.TimeIdx >= 0 ? v[c.Set.TimeIdx] : null);
                rec.Key = c.Clock.Key;
                rec.EndKey = c.Clock.EndKey;
                rec.Shown = c.Clock.Shown;
                rec.Timed = c.Clock.Timed;
                if (!rec.Timed) AddNote(rec, "Timestamp missing or not readable; kept next to the line above it");
                foreach (int i in c.Set.NoColumn)
                    if (!string.IsNullOrEmpty(v[i])) AddNote(rec, "Also logged: " + c.Set.Fields[i] + "=" + v[i]);
                return rec;
            }
            return null;
        }

        static void AddNote(Record rec, string note)
        {
            rec.Note = rec.Note == null ? note : rec.Note + "; " + note;
        }

        FieldSet MakeFieldSet(string[] names)
        {
            if (names.Length == 0) return null;
            FieldSet s = new FieldSet();
            s.Fields = names;
            s.OutCol = new int[names.Length];
            Dictionary<int, bool> used = new Dictionary<int, bool>();
            for (int i = 0; i < names.Length; i++)
            {
                int col;
                s.OutCol[i] = -1;
                bool builtIn = names[i] == "date" || names[i] == "time" || names[i] == "s-sitename";
                if (!builtIn && colOf.TryGetValue(names[i], out col) && !used.ContainsKey(col)) { s.OutCol[i] = col; used[col] = true; }
                else if (!(builtIn && Array.IndexOf(names, names[i]) == i))
                    s.NoColumn.Add(i);   // a repeated field, or one added after the first pass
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

            string siteId = Util.SiteId(fs.SiteIdx >= 0 ? v[fs.SiteIdx] : null, c.File.FolderName);
            if (c.Site == null || c.SiteId != siteId)
            {
                c.Site = siteIndex.Find(c.File.FullPath, siteId);
                c.SiteId = siteId;
            }
            bool ftp = fs.IsFtp || siteId.StartsWith("FTPSVC", StringComparison.OrdinalIgnoreCase) || siteId.StartsWith("MSFTPSVC", StringComparison.OrdinalIgnoreCase);
            bool mail = siteId.StartsWith("SMTPSVC", StringComparison.OrdinalIgnoreCase) || siteId.StartsWith("NNTPSVC", StringComparison.OrdinalIgnoreCase);
            string siteNote = null, siteName = "";
            if (c.Site.Timeline != null) siteName = c.Site.Timeline.NameAt(rec.Key, rec.Timed, out siteNote);
            row[0] = rec.Shown;
            row[1] = siteId;
            row[2] = siteName;
            if (siteNoteCol >= 0) row[siteNoteCol] = siteNote;
            for (int i = 0; i < v.Length; i++)
                if (fs.OutCol[i] >= 0) row[fs.OutCol[i]] = v[i];
            string status = fs.StatusIdx >= 0 ? v[fs.StatusIdx] : null;
            if (statusMeaningCol >= 0 && status != null && !ftp && !mail)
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
            if (rec.Comment) CommentRows++;
            else if (rec.Set == NoFields) NoFieldRows++;
            else
            {
                if (rec.Note != null) NotedRows++;
                if (!rec.Timed) UntimedRows++;
            }
            if (rec.Timed)
            {
                // A row older than one already written means IIS wrote it later than
                // the look-ahead covered. It is still written; the summary counts it.
                if (Last != null && string.CompareOrdinal(rec.Key, Last) < 0) OutOfOrderRows++;
                if (First == null || string.CompareOrdinal(rec.Key, First) < 0) First = rec.Key;
                if (Last == null || string.CompareOrdinal(rec.Key, Last) > 0) Last = rec.Key;
            }

            SiteStat s;
            string siteKey = c.Site.Server.Length == 0 ? siteId : siteId + "|" + c.Site.Server;
            if (!Sites.TryGetValue(siteKey, out s))
            {
                s = new SiteStat();
                s.SiteId = siteId;
                s.Server = c.Site.Label;
                Sites[siteKey] = s;
            }
            if (!string.IsNullOrEmpty(siteName)) s.SiteName = siteName;   // the newest one these rows had
            s.Rows++;
            s.Files[c.File.Index] = true;
            if (rec.Timed)
            {
                if (s.First == null || string.CompareOrdinal(rec.Key, s.First) < 0) s.First = rec.Key;
                if (s.Last == null || string.CompareOrdinal(rec.Key, s.Last) > 0) s.Last = rec.Key;
            }

            if (status != null) Count(ftp ? FtpStatusCounts : mail ? MailStatusCounts : StatusCounts, status);
            if (fs.MethodIdx >= 0 && v[fs.MethodIdx] != null) Count(ftp ? FtpCommandCounts : mail ? MailCommandCounts : MethodCounts, v[fs.MethodIdx]);
            if (fs.ClientIpIdx >= 0 && !string.IsNullOrEmpty(v[fs.ClientIpIdx]) && v[fs.ClientIpIdx] != "-") clientIps[v[fs.ClientIpIdx]] = true;
        }

        static void Count(Dictionary<string, long> d, string k)
        {
            long n;
            d.TryGetValue(k, out n);
            d[k] = n + 1;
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
            if (r == 0) r = a.File.Index.CompareTo(b.File.Index);
            return r != 0 ? r : a.SegmentNo.CompareTo(b.SegmentNo);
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
            w.Dispose();   // also flushes, and closes the file even if that fails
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
    if ($SiteId -match '^(W3SVC|FTPSVC)(\d+)$') { return [double]$Matches[2] }
    return [double]::MaxValue
}

# Dates always in the log's own form, whatever the computer's region settings.
function Format-Time([datetime]$Time, [string]$Format = 'yyyy-MM-dd HH:mm:ss') {
    return $Time.ToString($Format, [Globalization.CultureInfo]::InvariantCulture)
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
            if ($dt.Year -eq 9999) { $dt = $dt.AddYears(-1) }   # room to add a day
            $end = switch ($f[1]) { 'day' { $dt.AddDays(1) } 'minute' { $dt.AddMinutes(1) } default { $dt.AddSeconds(1) } }
            return @((Format-Time $dt), (Format-Time $end))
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
    # From cmd.exe, -Path "D:\Case 42\" arrives with a stray quote on the end.
    $Path = $Path.TrimEnd('"')
    $OutputPath = $OutputPath.TrimEnd('"')
    if ($Path.Contains('"') -or $OutputPath.Contains('"')) {
        throw "There is a stray quote in the folder path. In cmd.exe, leave off the last backslash: -Path `"D:\Case 42`" instead of -Path `"D:\Case 42\`"."
    }
    if ($Path.Trim() -match '^[\\/]{2}\.[\\/]' -or $OutputPath.Trim() -match '^[\\/]{2}\.[\\/]') {
        throw "Paths starting with \\.\ are not supported. Use an ordinary path such as C:\..."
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
        $endText = if ($toKeyExcl) { Format-Time ([datetime]::ParseExact($toKeyExcl, 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)).AddSeconds(-1) } else { '(end of logs)' }
        $windowText = '{0}  to  {1}' -f $startText, $endText
    }

    if ('Iis2Csv.Info' -as [type]) {
        if ([Iis2Csv.Info]::Version -ne $ToolVersion) {
            throw "A different version of iis2csv was already loaded in this PowerShell window. Open a new window and run it again."
        }
    } else {
        Add-Type -TypeDefinition $ParserSource.Replace('__VERSION__', $ToolVersion) -Language CSharp
    }

    # Check the output folder BEFORE creating anything, so nothing is ever
    # written into the evidence.
    $outDir = Get-FullFolderPath $OutputPath
    $rootCheck = $root.TrimEnd('\') + '\'
    $outCheck = $outDir.TrimEnd('\') + '\'
    if ($outCheck.StartsWith($rootCheck, [StringComparison]::OrdinalIgnoreCase) -or [Iis2Csv.Files]::IsInside($outDir, $root)) {
        throw "The output folder is inside the folder being parsed. Run iis2csv from another folder, or use -OutputPath, so nothing is written into the evidence."
    }
    if (-not [IO.Directory]::Exists($outDir)) {
        [void][IO.Directory]::CreateDirectory($outDir)
    }

    $stamp = Format-Time (Get-Date) 'yyyyMMdd_HHmmss'
    $base = [IO.Path]::Combine($outDir, "iis2csv_$stamp")
    $n = 1
    $name = $base
    while ([IO.File]::Exists("$name.csv") -or [IO.File]::Exists("$name.csv.partial") -or [IO.File]::Exists("${name}_summary.txt")) {
        $n++
        $name = "${base}_$n"
    }
    $csvPath = "$name.csv"
    $txtPath = "${name}_summary.txt"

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
        try { $len = (New-Object IO.FileInfo ([Iis2Csv.Files]::Safe($p))).Length } catch { $len = 0 }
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
        $lf.FolderName = ($p -split '\\')[-2]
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
        $why = @($walk.Errors) + @($failed | ForEach-Object { '{0}  ({1})' -f $_.RelPath, $_.Error })
        if ($why.Count -gt 0) {
            throw ("No IIS W3C logs could be read under {0}`n  {1:N0} item(s) could not be opened, for example:`n    {2}`n  If access was denied, run PowerShell as administrator." -f $root, $why.Count, (($why | Select-Object -First 5) -join "`n    "))
        }
        throw "No IIS W3C logs found under $root"
    }
    Complete-Step ("{0:N0} IIS log(s), {1:N0} rows" -f $w3c.Count, $totalRows)

    # 3. Site names from every IIS config copy -------------------------------
    $siteIndex = New-Object Iis2Csv.SiteIndex
    $configErrors = @()
    foreach ($p in $walk.Configs) {
        # Windows' templates and developer tools (IIS Express), not this server's settings.
        if ($p -match '\\(WinSxS|IIS ?Express|\.vs)\\') { continue }
        try {
            $settings = New-Object System.Xml.XmlReaderSettings
            $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
            $settings.XmlResolver = $null
            $stream = New-Object IO.FileStream([Iis2Csv.Files]::Safe($p), [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]'ReadWrite, Delete'))
            try {
                $xml = New-Object System.Xml.XmlDocument
                $xml.XmlResolver = $null
                $xml.Load([System.Xml.XmlReader]::Create($stream, $settings))
            } finally { $stream.Dispose() }
            $ids = New-Object 'System.Collections.Generic.List[string]'
            $names = New-Object 'System.Collections.Generic.List[string]'
            foreach ($node in $xml.SelectNodes('/configuration/system.applicationHost/sites/site')) {
                $id = $node.GetAttribute('id')
                if ($id) { $ids.Add($id); $names.Add($node.GetAttribute('name')) }
            }
            if ($xml.SelectSingleNode('/configuration/system.applicationHost/sites')) {
                $siteIndex.Add($p, [IO.File]::GetLastWriteTimeUtc([Iis2Csv.Files]::Safe($p)), $ids.ToArray(), $names.ToArray())
            }
        } catch {
            # A damaged config copy just means fewer site names; note it in the summary.
            $configErrors += $p
        }
    }
    $siteIndex.Build($files, $root)

    # 4. Merge everything into one time-ordered CSV --------------------------
    $fieldOrder = New-Object 'System.Collections.Generic.List[string]'
    foreach ($f in $w3c) {
        foreach ($name in $f.Fields) { if (-not $fieldOrder.Contains($name)) { $fieldOrder.Add($name) } }
    }

    Start-Step 3 'Parsing and sorting by time'
    $merger = [Iis2Csv.Merger]::new($files, $fieldOrder.ToArray(), $siteIndex, ($csvPath + '.partial'), $fromKey, $toKeyExcl)
    $partialPath = $csvPath + '.partial'   # only now is it ours to clean up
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
    for ($try = 1; ; $try++) {
        # Antivirus can hold a new file for a moment.
        try { [IO.File]::Move($partialPath, $csvPath); break }
        catch { if ($try -ge 10) { throw }; Start-Sleep -Milliseconds 500 }
    }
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
    $Summary.Add(("Run (UTC):         {0}   (took {1})" -f (Format-Time $started.ToUniversalTime()), $took))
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
        $Summary.Add(("Left out:          {0:N0} rows before the window, {1:N0} rows after it (the logs hold {2:N0} rows)" -f $merger.RowsBefore, $merger.RowsAfter, $merger.Processed))
        $Summary.Add(("Logs cover (UTC):  {0}  to  {1}" -f $logMin, $logMax))
    }
    if ($merger.First) {
        $Summary.Add(("Time range (UTC):  {0}  to  {1}" -f $merger.First, $merger.Last))
    } else {
        $Summary.Add('Time range (UTC):  no timestamped rows in the CSV')
    }
    $Summary.Add(("Unique client IPs: {0:N0}" -f $merger.UniqueClientIps))
    if ($merger.NotedRows -gt 0) {
        $Summary.Add(("Odd rows:          {0:N0} (see the Parse Note column)" -f $merger.NotedRows))
    }
    if ($merger.NoFieldRows -gt 0) {
        $Summary.Add(("No #Fields header: {0:N0} rows (whole line kept in the Parse Note column)" -f $merger.NoFieldRows))
    }
    if ($merger.CommentRows -gt 0) {
        $Summary.Add(("Commented out:     {0:N0} rows start with # but are not IIS header lines (worth a look: edited log?)" -f $merger.CommentRows))
    }
    if ($merger.UntimedRows -gt 0) {
        $Summary.Add(("No timestamp:      {0:N0} rows (missing or not readable; kept next to the line above)" -f $merger.UntimedRows))
    }
    if ($merger.OutOfOrderRows -gt 0) {
        $Summary.Add(("Rows out of order: {0:N0} (too far out of time order in the log to sort; kept where they fell)" -f $merger.OutOfOrderRows))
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
        $line = $fmt -f $s.SiteId, $nm, $s.FileCount, ('{0:N0}' -f $s.Rows), $s.First, $s.Last
        if ($siteIndex.Groups.Count -gt 1 -and $s.Server) { $line += '   [{0}]' -f $s.Server }
        $Summary.Add($line)
    }
    if ($siteIndex.Groups.Count -eq 0) {
        $Summary.Add('Site names from:   none found (no applicationHost.config under the input folder)')
    }
    foreach ($g in $siteIndex.Groups) {
        $Summary.Add(("Site names from:   {0}" -f (Get-RelativePath $root $g.Copies[$g.Copies.Count - 1].Path)))
    }

    if ($siteIndex.Changes.Count -gt 0) {
        $Summary.Add('')
        $Summary.Add('Site name changes')
        $Summary.Add('-----------------')
        foreach ($c in $siteIndex.Changes) {
            $what = switch ($c.Kind) {
                'renamed' { 'renamed  "{0}" -> "{1}"' -f $c.OldName, $c.NewName }
                'created' { 'created  "{0}"' -f $c.NewName }
                'removed' { 'removed  "{0}"' -f $c.OldName }
            }
            $when = if ($c.By) { 'between {0} and {1} (UTC)' -f $c.After, $c.By } else { 'date unknown' }
            $where = if ($siteIndex.Groups.Count -gt 1) { '   [{0}]' -f $c.Server } else { '' }
            $Summary.Add(("  Site {0}  {1}   {2}{3}" -f $c.SiteId, $what, $when, $where))
        }
        if (@($siteIndex.Changes | Where-Object { $_.By }).Count -gt 0) {
            $Summary.Add('  Site Name in the CSV is the name in use when the request was logged. The times come')
            $Summary.Add('  from the saved config copies, so changes older than the oldest copy cannot be seen.')
        }
        if (@($siteIndex.Changes | Where-Object { -not $_.By }).Count -gt 0) {
            $Summary.Add('  Date unknown: the dates on the config copies are not reliable (lost when collected, or')
            $Summary.Add('  an old config was put back), so Site Name in the CSV is the newest name for every row.')
        }
    }

    $sections = @(
        @('HTTP status codes', $merger.StatusCounts),
        @('HTTP methods', $merger.MethodCounts),
        @('FTP status codes', $merger.FtpStatusCounts),
        @('FTP commands', $merger.FtpCommandCounts),
        @('SMTP/NNTP status codes', $merger.MailStatusCounts),
        @('SMTP/NNTP commands', $merger.MailCommandCounts)
    )
    foreach ($sec in $sections) {
        $counts = $sec[1]
        if ($counts.Count -eq 0) { continue }
        $Summary.Add('')
        $Summary.Add($sec[0])
        $Summary.Add('-' * $sec[0].Length)
        # Scanners can send thousands of made-up methods; the CSV has them all.
        $top = @($counts.GetEnumerator() | Sort-Object @{ Expression = 'Value'; Descending = $true }, Key | Select-Object -First 50)
        $kw = [Math]::Max(5, (Get-MaxLength ($top | ForEach-Object { $_.Key })))
        foreach ($kv in $top) {
            $Summary.Add(("  {0}  {1,12:N0}" -f $kv.Key.PadRight($kw), $kv.Value))
        }
        if ($counts.Count -gt $top.Count) { $Summary.Add(("  ...and {0:N0} more" -f ($counts.Count - $top.Count))) }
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

    $ansi = @($w3c | Where-Object { $_.AnsiLines -gt 0 })
    $dated = @($w3c | Where-Object { $_.HeaderDate })
    $cut = @($w3c | Where-Object { $_.ReadError })
    $nul = @($w3c | Where-Object { $_.NulLines -gt 0 })
    if ($ansi.Count + $nul.Count + $dated.Count + $cut.Count -gt 0) {
        $Summary.Add('')
        $Summary.Add('Notes on parsed files')
        $Summary.Add('---------------------')
        foreach ($f in $nul) { $Summary.Add(("  Lines of NUL bytes ({0:N0}) inside: {1}  (crash, power loss or tampering)" -f $f.NulLines, $f.RelPath)) }
        foreach ($f in $cut) { $Summary.Add(("  READING STOPPED PARTWAY, rows are missing: {0}  ({1})" -f $f.RelPath, $f.ReadError)) }
        foreach ($f in $ansi) { $Summary.Add(("  Not valid UTF-8, read as Windows-1252: {1}  ({0:N0} line(s))" -f $f.AnsiLines, $f.RelPath)) }
        foreach ($f in $dated) { $Summary.Add(("  No date field, dates worked out from its #Date line: {0}" -f $f.RelPath)) }
    }

    $anyNotParsed = $httperr.Count + $blank.Count + $notIis.Count + $failed.Count + $configErrors.Count + $walk.Errors.Count + $walk.SkippedLinks.Count + $walk.OtherNames.Count
    if ($anyNotParsed -gt 0) {
        $Summary.Add('')
        $Summary.Add('Not parsed')
        $Summary.Add('----------')
        foreach ($f in $blank) {
            $why = if ($f.Kind -eq 'Empty') { 'empty (0 bytes)' } else { 'only NUL bytes, ' + (Format-Size $f.Bytes) }
            $Summary.Add(("  Log is {0}: {1}  (worth a look: wiped or crashed?)" -f $why, $f.RelPath))
        }
        $shown = 0
        foreach ($p in $walk.OtherNames) {
            if ($shown -ge 50) { $Summary.Add(("  ...and {0:N0} more like this" -f ($walk.OtherNames.Count - 50))); break }
            $Summary.Add(("  Named like an IIS log but not a .log file (renamed or compressed?): {0}" -f (Get-RelativePath $root $p)))
            $shown++
        }
        foreach ($f in $httperr) { $Summary.Add(("  HTTPERR log (not supported yet): {0}" -f $f.RelPath)) }
        foreach ($f in $failed) { $Summary.Add(("  Could not read: {0}  ({1})" -f $f.RelPath, $f.Error)) }
        $shown = 0
        # An IIS log folder or file name, but no IIS header: do not bury these in the list.
        $odd = @($notIis | Where-Object { $_.FolderName -match '^(W3SVC|FTPSVC)\d+$' -or ($_.RelPath -split '\\')[-1] -match '^u_(ex|in|nc)\d+' })
        foreach ($f in $odd) { $Summary.Add(("  Named like an IIS log but its header is missing: {0}  (worth a look: damaged or edited?)" -f $f.RelPath)) }
        $notIis = @($notIis | Where-Object { $odd -notcontains $_ })
        foreach ($f in $notIis) {
            if ($shown -ge 50) { $Summary.Add(("  ...and {0:N0} more .log files that are not IIS logs" -f ($notIis.Count - 50))); break }
            $Summary.Add(("  Not an IIS log: {0}" -f $f.RelPath))
            $shown++
        }
        foreach ($cfg in $configErrors) { $Summary.Add(("  Could not read IIS config: {0}" -f (Get-RelativePath $root $cfg))) }
        foreach ($d in $walk.SkippedLinks) { $Summary.Add(("  Link or junction not followed: {0}" -f (Get-RelativePath $root $d))) }
        foreach ($e in $walk.Errors) { $Summary.Add(("  Could not open: {0}" -f $e)) }
    }

    [IO.File]::WriteAllLines($txtPath, $Summary.ToArray(), (New-Object System.Text.UTF8Encoding($true)))

    Write-Host ''
    foreach ($line in $Summary) { Write-Host ('  ' + $line) }
    Write-Host ''
    Write-Host '  Done.' -ForegroundColor Green
    $problems = $failed.Count + $cut.Count + $walk.Errors.Count
    if ($problems -gt 0) {
        Write-Host ("  WARNING: {0:N0} log(s) or folder(s) could not be fully read. See 'Notes on parsed files' and 'Not parsed' above." -f $problems) -ForegroundColor Red
    }
    Write-Host ("  CSV:     {0}" -f $csvPath) -ForegroundColor Green
    Write-Host ("  Summary: {0}" -f $txtPath) -ForegroundColor Green
    Write-Host ''
}
catch {
    if ($script:StepPrefix) { Write-Host '' }
    Write-Host ''
    Write-Host ("  iis2csv failed: {0}" -f $_.Exception.Message) -ForegroundColor Red
    Write-Host ''
    exit 1
}
finally {
    # Also reached on Ctrl+C, so a half-written CSV is never left behind.
    if ($partialPath -and [IO.File]::Exists($partialPath)) {
        try { [IO.File]::Delete($partialPath) } catch { Write-Host "  Could not delete the unfinished file: $partialPath" -ForegroundColor Red }
    }
}
exit 0
