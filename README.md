# iis2csv

**IIS logs in, one easy-to-read CSV out.**

Point iis2csv at an `inetpub` folder, or at any folder that holds IIS logs: a triage collection, a copied `LogFiles` folder, or a mounted image. It finds every IIS log, merges all sites into **one CSV sorted by time**, and writes a summary of what it found.

It's built for incident response. Values are written exactly as IIS logged them, nothing is dropped, and the evidence folder is only ever read.

```
  ************************************************
  *                                              *
  *       _  _       ____                        *
  *      (_)(_) ___ |___ \   ___  ___ __   __    *
  *      | || |/ __|  __) | / __|/ __|\ \ / /    *
  *      | || |\__ \ / __/ | (__ \__ \ \ V /     *
  *      |_||_||___/|_____| \___||___/  \_/      *
  *                                              *
  *       IIS logs -> one easy-to-read CSV       *
  *         by MrVergilChair  |  v1.0.0          *
  *                                              *
  ************************************************

  Input:   E:\inetpub
  Output:  C:\Cases\Case42

  [1/4] Finding logs ................... done   24 .log file(s) found
  [2/4] Reading log headers ............ done   24 IIS log(s), 1,500,000 rows
  [3/4] Parsing and sorting by time .... done   1,500,000 rows in 4.0s
  [4/4] Hashing the CSV ................ done   SHA-256 0123456789ABCDEF...
```

---

## Contents

- [Features](#features)
- [Requirements](#requirements)
- [Download and verify](#download-and-verify)
- [If the script won't run](#if-the-script-wont-run)
- [Usage](#usage)
- [Time window (-From / -To)](#time-window--from---to)
- [Output](#output)
- [Columns](#columns)
- [What gets parsed](#what-gets-parsed)
- [Evidence handling](#evidence-handling)
- [Viewing the CSV](#viewing-the-csv)
- [Changelog](#changelog)
- [License](#license)

---

## Features

- **Finds the logs for you.** It searches the folder you give it and recognizes IIS logs by their header, so renamed or rearranged folders still work.
- **One CSV, every site, in time order.** All `W3SVC*` (web) and `FTPSVC*` (FTP) logs are merged and sorted by timestamp across every site. IIS sometimes writes rows a few seconds out of order, and these are put back in order too.
- **Site names, not just IDs.** It reads the `applicationHost.config` backups in `inetpub\history` to turn `W3SVC2` into the site's real name.
- **Important columns first.** The timestamp, site, client IPs (including `X-Forwarded-For`), method, URL, query and status are at the left, and the less important details are on the right.
- **No data changed or dropped.** Every column and every row is kept, including empty columns, repeated values and custom fields. A `Source File` and `Line Number` on every row lead back to the original line.
- **Copes with real-world logs.** It handles:
  - `#Fields` headers that change partway through a file
  - custom (`_x`) fields
  - older ANSI (Windows-1252) logs
  - NUL-byte gaps left by crashes
  - lines that don't match their header (kept, and marked in a `Parse Note` column)
  - logs that are still being written
- **Summary on screen and on disk.** It covers rows, time range, sites, status codes, methods, FTP commands, a column map, and anything it couldn't parse. The same summary is saved to a `.txt` file next to the CSV.
- **Optional time window.** `-From` and `-To` keep only the rows you care about. The summary shows exactly what was left out.
- **Fast.** Millions of rows take seconds, not minutes.
- **One file.** A single PowerShell script with nothing to install.

## Requirements

- Windows with **Windows PowerShell 5.1**, which is built into Windows 10, Windows 11 and Windows Server 2016 and later.
- PowerShell in **Full Language** mode. If AppLocker or WDAC locks PowerShell down, iis2csv says so; run it on an analysis machine instead.

It doesn't need admin rights or an internet connection, and doesn't use IIS itself.

## Download and verify

1. Open the [**Releases**](../../releases) page and download both files from the latest release:
   - `iis2csv.ps1`, the tool
   - `iis2csv.ps1.sha256`, its SHA-256 hash
2. Check that the download matches the published hash:

   ```powershell
   (Get-FileHash .\iis2csv.ps1 -Algorithm SHA256).Hash -eq (Get-Content .\iis2csv.ps1.sha256).Split(' ')[0]
   ```

   This should print `True`. If it prints `False`, don't run the file; download it again.

   On Linux or macOS: `sha256sum -c iis2csv.ps1.sha256` (or `shasum -a 256 -c iis2csv.ps1.sha256`).

3. Windows marks downloaded files as coming from the internet. Clear that mark so PowerShell will run the file:

   ```powershell
   Unblock-File .\iis2csv.ps1
   ```

## If the script won't run

If you see this error:

```
.\iis2csv.ps1 : File C:\Tools\iis2csv.ps1 cannot be loaded because running scripts is
disabled on this system. For more information, see about_Execution_Policies ...
```

Windows' **execution policy** is blocking scripts. This is the default on Windows 10 and 11. You don't need to change any system setting. Use either of these:

**Option 1: bypass for the current PowerShell window only.** Closing the window undoes it.

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\iis2csv.ps1 -Path E:\inetpub
```

**Option 2: bypass for a single run.**

```powershell
powershell -ExecutionPolicy Bypass -File .\iis2csv.ps1 -Path E:\inetpub
```

If it still won't run on a server, the file probably still has the downloaded-from-the-internet mark. Run `Unblock-File .\iis2csv.ps1`, then try again.

## Usage

```
.\iis2csv.ps1 -Path <folder> [-OutputPath <folder>] [-From <time>] [-To <time>]
```

| Argument | Required | Description |
|---|---|---|
| `-Path <folder>` | Yes | The `inetpub` folder, or any folder that holds IIS logs. It's searched recursively. |
| `-OutputPath <folder>` | No | Where the CSV and summary are written. The default is the current folder. It must not be inside `-Path`, so nothing is ever written into the evidence. |
| `-From <time>` | No | Keep only rows at or after this time (UTC). |
| `-To <time>` | No | Keep only rows at or before this time (UTC). |
| `-h`, `-Help` | No | Show the arguments, examples and output files. |

**Examples**

```powershell
# A live server or a mounted image
.\iis2csv.ps1 -Path E:\inetpub

# A triage collection, writing the output to a case folder
.\iis2csv.ps1 -Path "D:\Case 42\C\inetpub" -OutputPath C:\Cases\Case42

# Just the logs folder
.\iis2csv.ps1 -Path D:\Collection\C\inetpub\logs\LogFiles

# One afternoon (UTC)
.\iis2csv.ps1 -Path E:\inetpub -From "2026-12-08 12:00" -To "2026-12-08 17:59"
```

If something is wrong, it stops with a clear message and the correct usage, and writes no files. That covers no `-Path`, a folder that doesn't exist, a file instead of a folder, an unknown argument, or a date it can't read.

## Time window (-From / -To)

Both options are optional. Without them every row is kept.

- **Times are in UTC.** IIS logs in UTC, so the times you give are UTC too.
- **Both ends are included, at the detail you give:**

  | You type | It covers |
  |---|---|
  | `2026-12-08` | the whole day |
  | `2026-12-08 14:00` | that whole minute (14:00:00 to 14:00:59) |
  | `2026-12-08 14:00:30` | just that second |

  `-From 2026-12-08 -To 2026-12-08` gives you all of December 8.
- **You can write dates in other styles:** slashes (`2026/12/08 14:00`) and ISO form (`2026-12-08T14:00:30Z`) work too.
- **Quotes:** put a value in quotes when it contains a space, like `-From "2026-12-08 14:00"`.
- **You can give just one end.** Use only `-From` or only `-To`.
- **The summary shows what the window did:**
  - the exact command you ran
  - the window used
  - how many rows fell before and after it
  - the time range the logs actually cover

  That way anyone reading it later knows the CSV is a slice and not the whole log.
- **Rows with no timestamp are always kept.** These are lines with no `#Fields` header above them, so they can't be placed in time.

## Output

Each run writes two files to the output folder, named by when it ran:

| File | Contents |
|---|---|
| `iis2csv_<date>_<time>.csv` | Every request, sorted by time across all sites. UTF-8 with a byte-order mark, so Excel reads it correctly. |
| `iis2csv_<date>_<time>_summary.txt` | The summary printed at the end of the run. |

The CSV is written to a temporary `.partial` file first and renamed only when it's complete, so a half-written CSV is never left behind.

The summary includes:
- the tool version, the command, the input and output, and the CSV's size and **SHA-256** hash
- the rows written, the time range and the number of unique client IPs
- each site's ID, name, number of files, rows, and first and last request
- counts of HTTP status codes and methods, and of FTP status codes and commands
- a column map showing which IIS field each CSV column came from
- notes on anything unusual: odd-length rows, out-of-order rows, NUL-byte gaps, ANSI-encoded files
- **anything not parsed**: empty or NUL-filled logs (worth a look, since they may have been wiped), HTTPERR logs, non-IIS `.log` files, read errors, and links that weren't followed

## Columns

The columns are ordered for triage: who, what, how it went, then the details.

| # | Column | IIS field |
|---|---|---|
| 1 | Timestamp (UTC) | `date` + `time` |
| 2 | Site ID | `s-sitename`, or the log folder name |
| 3 | Site Name | `applicationHost.config` |
| 4 | X-Forwarded-For | `X-Forwarded-For` (other proxy client-IP headers such as `X-Real-IP` sit here too) |
| 5 | Client IP | `c-ip` |
| 6 | Username | `cs-username` |
| 7 | Method | `cs-method` |
| 8 | URL Path | `cs-uri-stem` |
| 9 | Query String | `cs-uri-query` |
| 10 | Status | `sc-status` |
| 11 | Status Meaning | added: the HTTP reason phrase, for example `404` becomes `Not Found` |
| 12 | User Agent | `cs(User-Agent)` |
| 13 | Referrer | `cs(Referer)` |
| 14 | Bytes Sent | `sc-bytes` |
| 15 | Time Taken (ms) | `time-taken` |
| 16 to 19 | Server Name, Server IP, Server Port, Host | `s-computername`, `s-ip`, `s-port`, `cs-host` |
| 20 to 24 | Bytes Received, Substatus, Win32 Status, HTTP Version, Cookie | `cs-bytes`, `sc-substatus`, `sc-win32-status`, `cs-version`, `cs(Cookie)` |
| ... | Any other custom fields | as logged |
| last | Source File, Line Number, Parse Note | added: where the row came from, and a note if the line didn't match its header |

A column only appears if at least one log has that field. FTP logs add `Client Port`, `FTP Full Path` and `FTP Session`.

`-` means IIS had no value for that field. It's kept as-is.

## What gets parsed

| Log | Parsed? |
|---|---|
| IIS W3C logs: `u_ex*.log`, `ex*.log` and `*_x.log` with custom fields, in `W3SVC*` and `FTPSVC*` folders | Yes |
| IIS logs anywhere else in the folder, found by their header | Yes |
| HTTPERR logs (`httperr*.log`) | Not yet. They're listed in the summary |
| Other `.log` files (Windows Firewall, setup logs and so on) | No. They're listed in the summary, so you know they were skipped |
| Empty or NUL-filled logs | Listed in the summary as worth a look |

## Evidence handling

- **Read-only.** iis2csv never writes to, renames or deletes anything in `-Path`. It refuses an `-OutputPath` inside `-Path` before creating anything.
- **Safe on live servers.** Logs are opened with sharing that lets IIS keep writing. If a log grows during the run, the summary says so.
- **Values are never changed.** Every value is written exactly as logged. Columns iis2csv adds are labeled `added:` in the summary's column map.
- **Traceable.** Every row has its `Source File` and `Line Number`.
- **Hashed.** The SHA-256 of the CSV is recorded in the summary.
- **No surprises.** Junctions and symbolic links aren't followed, and are listed in the summary. `applicationHost.config` is read with external entities disabled.

## Viewing the CSV

Use [**Timeline Explorer**](https://ericzimmerman.github.io/) (Eric Zimmerman's tools). It handles millions of rows, filters and groups columns quickly, and doesn't treat text as formulas.

If you use Excel instead, keep two things in mind:
- **Row limit:** Excel stops at **1,048,576 rows**. Busy servers go past that quickly, so use `-From` / `-To` to cut the CSV down.
- **Formulas:** Excel can treat values starting with `=`, `+`, `-` or `@` as formulas. In web logs those values are attacker-controlled, so be careful opening them.

## Changelog

### 1.0.0
First release.
- Finds IIS W3C logs (web and FTP) anywhere under the folder you give it
- One CSV of every site, sorted by time, with nothing dropped or changed
- Site names from `applicationHost.config` history
- Triage-ordered columns, plus added Status Meaning, Source File, Line Number and Parse Note
- Summary on screen and in a `.txt` file, with the CSV's SHA-256 hash
- Optional `-From` / `-To` time window (UTC)
- `-h` help, and clear errors for missing or wrong arguments

## License

[MIT](LICENSE). Free to use, change and share, with credit.

---

Developed by [**MrVergilChair**](https://github.com/MrVergilChair).
