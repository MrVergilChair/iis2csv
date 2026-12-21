# iis2csv

**IIS logs in, one easy-to-read CSV out.**

Point iis2csv at an `inetpub` folder, or any folder that holds IIS logs. It finds every IIS log, merges all sites into **one CSV sorted by time**, and writes a summary of what it found. Values are written exactly as IIS logged them, nothing is dropped, and the folder you point it at is only ever read.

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
  *         by MrVergilChair  |  v1.1.0          *
  *                                              *
  ************************************************
```

## Features

- Finds IIS web and FTP logs by their header, so renamed folders still work
- One CSV of every site, sorted by time
- Site names read from `applicationHost.config`, using the name each site had at the time of the request
- The most useful columns first: timestamp, site, client IPs, method, URL, status
- A summary on screen and in a `.txt` file next to the CSV
- An optional time window with `-From` / `-To`
- A single script with nothing to install

## Requirements

Windows PowerShell 5.1, which is built into Windows 10, Windows 11 and Windows Server 2016 and later.

## Download

From [**Releases**](../../releases), download `iis2csv.ps1` and `iis2csv.ps1.sha256`. Then check that the download matches the published hash, and clear the downloaded-file mark so PowerShell will run it:

```powershell
(Get-FileHash .\iis2csv.ps1 -Algorithm SHA256).Hash -eq (Get-Content .\iis2csv.ps1.sha256).Split(' ')[0]
Unblock-File .\iis2csv.ps1
```

The first line should print `True`.

## If the script won't run

If PowerShell says *running scripts is disabled on this system*, bypass the execution policy for that run only. No system setting is changed:

```powershell
powershell -ExecutionPolicy Bypass -File .\iis2csv.ps1 -Path E:\inetpub
```

## Usage

```
.\iis2csv.ps1 -Path <folder> [-OutputPath <folder>] [-From <time>] [-To <time>]
```

| Argument | Description |
|---|---|
| `-Path` | Required. The `inetpub` folder, or any folder that holds IIS logs. |
| `-OutputPath` | Where to write the output. Defaults to the current folder. |
| `-From` / `-To` | Optional. Keep only rows in this time window, in UTC. For example `2026-12-08`, `"2026-12-08 14:00"` or `"2026-12-08 14:00:30"`. |
| `-h` | Show help. |

```powershell
.\iis2csv.ps1 -Path E:\inetpub
.\iis2csv.ps1 -Path E:\inetpub -OutputPath C:\Cases\Case42 -From "2026-12-08 12:00" -To 2026-12-08
```

## Output

- `iis2csv_<date>_<time>.csv`: every request, sorted by time
- `iis2csv_<date>_<time>_summary.txt`: the run summary, including the CSV's SHA-256 hash

## Columns

Columns appear in this order, renamed from their IIS field names. A column only appears if at least one log has that field.

| Column | IIS field |
|---|---|
| Timestamp (UTC) | `date` + `time` |
| Site ID | `s-sitename` |
| Site Name | added: from `applicationHost.config` |
| Site Name Note | added: only appears if a site in the logs changed name |
| X-Forwarded-For | `X-Forwarded-For` |
| Client IP | `c-ip` |
| Username | `cs-username` |
| Method | `cs-method` |
| URL Path | `cs-uri-stem` |
| Query String | `cs-uri-query` |
| Status | `sc-status` |
| Status Meaning | added: for example `404` becomes `Not Found` |
| User Agent | `cs(User-Agent)` |
| Referrer | `cs(Referer)` |
| Bytes Sent | `sc-bytes` |
| Time Taken (ms) | `time-taken` |
| Server Name | `s-computername` |
| Server IP | `s-ip` |
| Server Port | `s-port` |
| Host | `cs-host` |
| Bytes Received | `cs-bytes` |
| Substatus | `sc-substatus` |
| Win32 Status | `sc-win32-status` |
| HTTP Version | `cs-version` |
| Cookie | `cs(Cookie)` |
| *(other custom fields)* | as logged |
| Source File | added: the log file the row came from |
| Line Number | added: the row's line in that file |
| Parse Note | added: only set when a line didn't match its header |

## Limitations

- Site names and name changes come from the config copies IIS keeps in `inetpub\history`. IIS keeps only the last 10 by default, so older changes can't be seen.
- Only IIS logs in W3C format (the default) are parsed. HTTPERR logs are listed in the summary but not parsed.

## License

[MIT](LICENSE)

---

Developed by [**MrVergilChair**](https://github.com/MrVergilChair).
