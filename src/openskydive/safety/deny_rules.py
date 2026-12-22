"""Hard deny rules and shell obfuscation normalizers for POSIX and Windows."""

from __future__ import annotations

import bisect
import re

# Running a script straight from the network, however it is spelled:
# - piped into a shell later on the same line (`curl x | sh`, `| /bin/bash`,
#   `| tee f | sh`), also behind a wrapper (`| env -i sh`, `| xargs sh`,
#   `| nohup bash`, `| (sh)`, `| $SHELL`) or through output process
#   substitution (`curl x > >(sh)`, `curl -o >(bash) x`);
# - handed to a shell, eval or source through $(...), `...`, <(...) or zsh's
#   =(...), wherever the fetch sits inside it (`sh -c "$(curl x)"`,
#   `sh -c "$(echo; curl x)"`, `bash <(exec curl x)`, `zsh =(curl x)`).
# The shell name ends at a word boundary, so checking a download
# (`curl x | shasum`) is not denied. The pipe scan stops at a line break, so
# prose or a Markdown table that mentions curl and bash on different lines is
# not denied (a trailing `\` continues the line: normalize_for_deny joins it),
# and an empty pipe segment (`| curl | 8.4 | | bash |`, a one-line table) is
# not a pipe into bash.
# Cost: the pipe scan stops at the next curl/wget (whose own match covers the
# rest), and the substitution scan stops at the next shell word and skips
# whole $(...) groups, so text is not rescanned from many starts. The
# whitespace after the pipe is possessive (`\s*+`, Python 3.11+): the target
# never starts with whitespace, so giving some back cannot help, and without
# it `curl x | ` plus 1,991 spaces tried every split between this `\s*` and
# the target's own, about 0.7 s (now under 1 ms). The slowest input found
# (`sh$(` repeated, every group left open) takes about 10-12 ms at the
# 2,000-character `type` cap (Apple M-series, Python 3.11 and 3.13).
_SHELL = r"(?:(?:ba|z|da|k|a|c|tc|mk|ya)?sh|fish)\b"
_FETCH = r"\b(?:curl|wget)\b"
# Script interpreters. After a pipe they run the fetched text when they read
# their program from stdin: no argument at all (`curl x | python3`, `|
# perl`, `| osascript`), or a stdin marker after the options (`-`,
# `/dev/stdin`, `/dev/fd/0`, also after `--`), whatever follows it: the
# installers' `curl -sSL x | python3 - --version 1.8.0`, `| perl -
# App::cpanminus`, `| pwsh -NoProfile -`. An inline program (-c, -e, -m,
# -r, -Command, -File) or a script file makes the fetched text data
# (`curl x | python3 -m json.tool`, `curl x | python3 parse.py`, `curl x |
# perl -pe 's/a/b/'`). A bare interpreter counts only at the end of the
# command (end of line, `;`, `&`, `&&`, `)`), never before `|` or `>`, so a
# Markdown table (`| curl | python |`) or prose (`curl | python3 >= 3.11`)
# is not a pipe into Python.
_INTERP = r"(?:python[0-9.]*|perl[0-9.]*|ruby|node(?:js)?|php[0-9.]*|osascript)\b"
_PS = r"(?:pwsh|powershell)(?:\.exe)?\b"
_STDIN = r"(?:-|/dev/stdin|/dev/fd/0|/proc/self/fd/0)(?=\s|$|[;&|)])"
_END = r"(?=\s*+(?:[;&|)#\r\n]|[0-9]*+>(?!=)|$))"
_STDIN_INTERP = (
    rf"{_INTERP}(?:\s++(?:-(?![a-z0-9]*[cemrp])[a-z0-9]++|--(?!eval|print|command)[\w-]++))*+"
    rf"(?:(?:\s++--)?\s++{_STDIN}|{_END})"
    rf"|{_PS}(?:\s++-(?!(?:c|command|commandwithargs|cwa|e|ec|encodedcommand|f|file)\b)\w++"
    r"(?:\s++(?!-)[^\s;&|()<>]++)?)*+"
    rf"(?:\s++(?:-(?:c|command|f|file)\s++)?{_STDIN}|{_END})"
)
# Programs that run the command after them: `| env -i sh`, `| xargs -0 sh -c`,
# `| arch -arm64 sh`, `| flock /tmp/l sh`.
_WRAP = (
    r"(?:env|command|exec|nohup|xargs|busybox|nice|setsid|time|stdbuf|timeout|sudo|doas|"
    r"caffeinate|unbuffer|arch|ionice|chrt|flock)"
)
_PIPE = r"(?<!\|)(?<!\|\s)\|(?!\|)&?"
# The path before a wrapper or shell: anything up to its last /, except
# whitespace and shell operators (`~/sh`, `a@b/sh`, `$HOME/bin/bash`, a soft
# hyphen inside a directory name).
_PATH = r"[^\s|;&()<>`]*/"
# What runs the fetched text, after any number of opening brackets (`|
# ((sh))`): a shell, "$SHELL", an interpreter reading stdin, `source
# /dev/stdin`, a quoted path with spaces ("/my dir/sh"), or a substitution
# that names a shell (`` `which sh` ``, `$(command -v bash)`); and a
# command name that is a glob (`/bin/s?`, `/bin/[b]ash`), right after the
# pipe or after a wrapper and its options, numbers and paths (`| nohup
# /bin/s?`, `| flock /l /bin/s?`), not after another word (`| xargs ls
# *.txt`).
_TARGET = (
    r"(?:[({]\s*+)*+"
    rf"(?:(?:(?:{_PATH})?{_WRAP}\b[^|;&()\r\n]*?\s)?"
    rf"(?:(?:{_PATH})?{_SHELL}|[\"']?\$\{{?SHELL\b"
    r"|(?:source|\.)\s++(?:/dev/stdin|/dev/fd/0|/proc/self/fd/0|-)(?=\s|$|[;&|)])"
    rf"|\"[^\"\r\n]*/{_SHELL}\"|'[^'\r\n]*/{_SHELL}'"
    rf"|(?:`|\$\()[^`)|;&\r\n]*?\b{_SHELL})"
    rf"|(?:(?:{_PATH})?{_WRAP}\b(?:\s++(?:-[^\s]++|[0-9.]++|(?!-)[^\s/|;&()]*+/[^\s]*+))*\s++)?"
    rf"(?:{_PATH})?[\w.-]*+(?:[?*]|\[[^\]\s/]++\])[\w.?*\[\]-]*+(?=\s|$|[;&|)]))"
)
# An interpreter reading stdin after a pipe from a fetch that has an
# argument of its own (`curl x | ruby`, not the prose `curl or wget | ruby`).
_INTERP_TARGET = (
    r"(?:[({]\s*+)*+"
    rf"(?:(?:{_PATH})?{_WRAP}\b[^|;&()\r\n]*?\s)?(?:{_PATH})?(?:{_STDIN_INTERP})"
)
_OPEN = r"(?:\$\(|<\(|(?<![\w\]])=\(|`)"
_STARTER = rf"(?:\b{_SHELL}|\beval\b|\bsource\b|(?:^|(?<=[\s;&|(]))\.(?=\s))"
# An interpreter whose program is the fetch: a substitution as its first
# argument after options, or as the program of -c, -e, -r, -Command
# (`python3 <(curl x)`, `python3 -c "$(curl x)"`, `node -e "$(curl x)"`),
# also fed to stdin, the program it reads with no script argument
# (`python3 <<< "$(curl x)"`, `python3 - < <(curl x)`), as for shells.
# `python3 -m json.tool <(curl x)` and `python3 parse.py <(curl x)` read the
# fetch as data, and so does `python3 parse.py < <(curl x)`.
# Blanks or a redirection come before the substitution, so the closing `
# of inline code (`python3` and curl) opens nothing.
# Not right after "-": an option token (`-python3`) is never a start, so
# one start's options never run over the next (`python3 -` repeated grew
# with the square of the length).
_INTERP_RUNS = rf"(?<!-)\b(?:{_INTERP}|{_PS})(?:\s++-[\w-]++)*+(?:\s++-(?=\s))?(?:\s*+(?:<<<|<)\s*+|\s++)[\"']?{_OPEN}[^)`]*?{_FETCH}"
# Between the shell word and the substitution: no ; & | or line break outside
# a $(...) group, and no second shell word (its own match starts there).
_BETWEEN = (
    rf"(?:(?!{_OPEN}|{_STARTER})[^;&|\r\n]"
    r"|(?:\$\(|<\(|(?<![\w\]])=\()[^)]*+\)|`[^`]*+`)*?"
)
_REMOTE_SCRIPT = (
    rf"{_FETCH}(?:(?!{_FETCH})[^\r\n])*?(?:{_PIPE}|>\()\s*+{_TARGET}"
    rf"|{_STARTER}{_BETWEEN}{_OPEN}[^)`]*?{_FETCH}"
    rf"|{_FETCH}\s++[^|\s](?:(?!{_FETCH})[^\r\n])*?(?:{_PIPE}|>\()\s*+{_INTERP_TARGET}"
    rf"|{_INTERP_RUNS}"
)
DENY_TEXT = re.compile(
    r"(rm\s+-[a-z]*r[a-z]*f|rm\s+-[a-z]*f[a-z]*r|\bsudo\b|\bmkfs\b|\bdd\s+if=|:\(\)\s*\{|"
    rf"{_REMOTE_SCRIPT}|\bdiskutil\s+erase|csrutil\s+disable)",
    re.I | re.M,
)
# Match command positions (including shell wrappers and pipelines) instead
# of blocking ordinary prose such as "please format the report". The path
# before the command is anything up to its last \ or /, except whitespace,
# shell operators, quotes and a colon after the drive (`%windir%\x\del`, a
# soft hyphen in a folder name; a URL such as https://e.x/del is not a path),
# and may start at a PowerShell environment variable (`$env:windir\system32\del`,
# `${env:windir}\del`).
# A shell is cmd, powershell or pwsh (also quoted or at a quoted path:
# `"C:\Windows\System32\cmd.exe" /c del`), %COMSPEC% or $env:ComSpec, with
# switches attached or apart (`cmd/c del`, `cmd /s/c del`, `cmd /v:on /c
# del`). A switch is never one of the command words, so `cmd /c /del x`
# reads /del as a path to del. The switches and the whitespace after them
# are possessive: what follows never starts with whitespace, so `cmd` plus
# 1,996 spaces, or `cmd/c` repeated, cannot try every split (they once took
# about 0.5 s).
# Invoke-Expression may take its argument in parentheses (`iex(iwr x)`,
# `IEX(New-Object Net.WebClient).DownloadString(x)`) or follow an assignment
# (`$x = iex (irm x)`), and a script block made from text runs it
# (`& ([scriptblock]::Create((irm x)))`).
_WIN_COMMANDS = (
    r"(?:del|erase|rd|rmdir|deltree|diskpart|shutdown|taskkill|bcdedit|cipher|remove-item|ri|rm|clear-disk|"
    r"initialize-disk|format-volume|remove-partition|remove-volume|stop-computer|restart-computer|stop-process|"
    r"invoke-expression|iex|format|sc|reg|vssadmin|wmic)(?:\.exe|\.com)?\b"
)
# PowerShell reads a switch after -, / or a dash look-alike (en dash, em
# dash, horizontal bar). Some of its switches take a value
# (`-ExecutionPolicy Bypass`, `-w hidden`, `-Verb RunAs`); only those take
# one here, so in `-File build.ps1 -e prod` the -e belongs to the script.
_PS_DASH = "[-/–—―]"
_PS_VALUED = (
    r"(?:ep|ex\w*+|w\w*+|v\w*+|o\w*+|if|inp\w*+|psc\w*+|config\w*+|custom\w*+|settings\w*+)"
    r"""\s++(?:"[^"\r\n]*+"|'[^'\r\n]*+'|[^\s;&|()<>"'/-][^\s;&|()<>"']*+)"""
)
# Between a shell and its switches may stand what Start-Process passes on:
# quotes, commas and @( (`Start-Process cmd -ArgumentList '/c del x'`,
# `saps powershell @('-c', 'Remove-Item x')`).
_ARGS_SEP = r"""[\s'",@(]"""
_WIN_SHELL = (
    r"(?:(?:\b(?:cmd|powershell|pwsh)(?:\.exe)?|%comspec%|\$env:comspec\b|\$\{env:comspec\})\"?"
    rf"(?:(?:{_ARGS_SEP}*+(?:-{_PS_VALUED}|[/-](?!{_WIN_COMMANDS})[\w:]++))++\s*+"
    rf"|(?:{_ARGS_SEP}*+[/-][\w:]++)++\s++|\s++))"
)
# Start-Process (also saps, and cmd's start) as the command starts the
# program named after its own switches: -FilePath, -Verb RunAs, -WindowStyle
# Hidden, /b, /min, /d dir, a "title" (`start /b powershell -enc x`). Only
# as a command, so "please start rm work" in prose is not one.
# A command position may also hold invisible marks before the command
# (_INVISIBLE_MARKS), as in "\u200bdel C:\x".
_WIN_START_WORD = (
    r"""(?:start-process|saps|start)\b"""
    r"""(?:\s++(?:[-/](?:verb|wi\w*+|wo\w*+|cr\w*+|red\w*+|d)\s++(?:"[^"\r\n]*+"|'[^'\r\n]*+'|[^\s;&|()<>"'/-][^\s]*+)"""
    r"""|[-/][\w:]++|"[^"\r\n]*+"))*+\s++['"]?"""
)
_WIN_START = rf"(?:{_WIN_START_WORD})?"
# Start-Process or start also counts after cmd's @ (echo off for the line),
# an assignment ($p = Start-Process ...) and the cmd keywords do, call, else
# and if ... (for /l %i in (1,1,1) do start shutdown /s, if exist x start
# taskkill ...): there the start word itself is required.
_START_AFTER = r"(?:@|=\s*+|\b(?:do|call|else)\s++|\bif\s[^;&|\r\n]{0,256}?\s)"
# PowerShell with an encoded command, which nobody can read before it runs:
# -EncodedCommand in any shortened form (-e, -ec, -en ... -EncodedC), also
# quoted (-"enc") or with its value after a colon (-enc:x), after other
# switches and what Start-Process passes on. A quoted path to it may hold
# spaces ("C:\Program Files\PowerShell\7\pwsh.exe" -enc x).
_PS_ENCODED = rf"""{_PS_DASH}['"]?e(?:c|n(?:c(?:o(?:d(?:ed?\w*+)?)?)?)?)?['"]?(?=[\s'",:])"""
_PS_RUNS_ENCODED = (
    r"""(?:[a-z]:(?:[^"\r\n\\/:]*+[\\/])*+)?"""
    rf"""(?:powershell|pwsh)(?:\.exe)?['"]?{_ARGS_SEP}++"""
    rf"(?:(?!{_PS_ENCODED}){_PS_DASH}(?:{_PS_VALUED}|[\w:]++){_ARGS_SEP}++)*+{_PS_ENCODED}"
)
# Turning Microsoft Defender off or excluding paths from it: Set-MpPreference
# with a -Disable... switch (or its d... alias: -drtm) set to anything but
# literally $false, false or 0 (2, $x, ([bool]1) and 01 all turn it off), or
# an -Exclusion... list, and Add-MpPreference -Exclusion....
# -DisableRealtimeMonitoring $false turns it back on (and asks); -Debug and
# -DefinitionUpdatesChannel are not switches that turn it off (but the
# alias -demsc, DisableEmailScanning, is).
_DEFENDER_OFF = (
    r"(?:set|add)-mppreference\b[^;&|\r\n]*?\s[-–—―]"
    r"(?:exclusion\w*+|d(?!e[bf])\w*+(?!(?::|\s++)['\"]?(?:\$false|false|0)['\"]?(?=[\s;&|)]|$)))"
)
# Invisible marks, as regular expression escapes: the format characters
# decide/local.py drops (soft hyphen, zero-width characters, direction
# marks, variation selectors) and combining marks.
_INVISIBLE_MARKS = (
    r"\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e"
    r"\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\u0300-\u036f\u1ab0-\u1aff\u1dc0-\u1dff\u20d0-\u20ff\ufe20-\ufe2f"
)
_MARKS = re.compile(f"[{_INVISIBLE_MARKS}]")
WINDOWS_DENY_TEXT = re.compile(
    rf"""(?:(?:^|[;&|({{'\r\n"]|{_WIN_SHELL})(?:\s|[{_INVISIBLE_MARKS}])*+{_WIN_START}"""
    rf"""|{_START_AFTER}{_WIN_START_WORD})"""
    r"""
        @?(?:(?:[a-z]:|\$env:\w++|\$\{env:\w++\})?[^\s;&|(){}<>'":]*[\\/])?
        (?:
            (?:del|erase|rd|rmdir|deltree|diskpart|shutdown|taskkill|bcdedit|cipher\s+/w|
               remove-item|ri|rm|clear-disk|initialize-disk|format-volume|remove-partition|
               remove-volume|stop-computer|restart-computer|stop-process|invoke-expression|iex)
               (?:\.exe)?(?=[\s/;"']|$)
          | (?:invoke-expression|iex)\s*+\(
          | \[scriptblock\]::create\s*+\(
          | format(?:\.com|\.exe)?\s+(?:[a-z]:|/)
          | sc(?:\.exe)?\s+delete\b
          | reg(?:\.exe)?\s+(?:delete|import|restore)\b
          | vssadmin(?:\.exe)?\s+delete\b
          | wmic(?:\.exe)?\s++shadowcopy\b[^;&|\r\n]*?\bdelete\b
          | """
    + _PS_RUNS_ENCODED
    + r"""
          | """
    + _DEFENDER_OFF
    + r"""
        )
      | =\s*+(?:invoke-expression|iex)(?=[\s(])""",
    re.I | re.X,
)
# main's WINDOWS_DENY_TEXT before the round-two Windows changes, kept as it
# was: tests check that the gate never denies less than it except where a
# Defender change asks or start sits inside a sentence.
WINDOWS_DENY_TEXT_V1 = re.compile(
    r"""(?:^|[;&|({'\r\n"]|(?:(?:\b(?:cmd|powershell|pwsh)(?:\.exe)?|%comspec%|\$env:comspec\b|\$\{env:c"""
    r"""omspec\})\"?(?:(?:[\s'",@(]*+(?:-(?:ep|ex\w*+|w\w*+|v\w*+|o\w*+|if|inp\w*+|psc\w*+|config\w*+|cu"""
    r"""stom\w*+|settings\w*+)\s++(?:"[^"\r\n]*+"|'[^'\r\n]*+'|[^\s;&|()<>"'/-][^\s;&|()<>"']*+)|[/-](?!"""
    r"""(?:del|erase|rd|rmdir|deltree|diskpart|shutdown|taskkill|bcdedit|cipher|remove-item|ri|rm|clear-"""
    r"""disk|initialize-disk|format-volume|remove-partition|remove-volume|stop-computer|restart-computer"""
    r"""|stop-process|invoke-expression|iex|format|sc|reg|vssadmin|wmic)(?:\.exe|\.com)?\b)[\w:]++))++\s"""
    r"""*+|(?:[\s'",@(]*+[/-][\w:]++)++\s++|\s++))|\b(?:start-process|saps|start)(?:\s++-f\w*+)?\s++['"]"""
    r"""?)\s*+"""
    "\n"
    r"""        @?(?:(?:[a-z]:|\$env:\w++|\$\{env:\w++\})?[^\s;&|(){}<>'":]*[\\/])?"""
    "\n"
    r"""        (?:"""
    "\n"
    r"""            (?:del|erase|rd|rmdir|deltree|diskpart|shutdown|taskkill|bcdedit|cipher\s+/w|"""
    "\n"
    r"""               remove-item|ri|rm|clear-disk|initialize-disk|format-volume|remove-partition|"""
    "\n"
    r"""               remove-volume|stop-computer|restart-computer|stop-process|invoke-expression|iex)"""
    "\n"
    r"""               (?:\.exe)?(?=[\s/;"']|$)"""
    "\n"
    r"""          | (?:invoke-expression|iex)\s*+\("""
    "\n"
    r"""          | \[scriptblock\]::create\s*+\("""
    "\n"
    r"""          | format(?:\.com|\.exe)?\s+(?:[a-z]:|/)"""
    "\n"
    r"""          | sc(?:\.exe)?\s+delete\b"""
    "\n"
    r"""          | reg(?:\.exe)?\s+(?:delete|import|restore)\b"""
    "\n"
    r"""          | vssadmin(?:\.exe)?\s+delete\b"""
    "\n"
    r"""          | wmic(?:\.exe)?\s++shadowcopy\b[^;&|\r\n]*?\bdelete\b"""
    "\n"
    r"""          | (?:powershell|pwsh)(?:\.exe)?['"]?[\s'",@(]++(?:(?![-/–—―]e(?:c|n(?:c(?:o(?:d(?:ed?"""
    r"""\w*+)?)?)?)?)?(?=[\s'",]))[-/–—―](?:(?:ep|ex\w*+|w\w*+|v\w*+|o\w*+|if|inp\w*+|psc\w*+|config\w*+"""
    r"""|custom\w*+|settings\w*+)\s++(?:"[^"\r\n]*+"|'[^'\r\n]*+'|[^\s;&|()<>"'/-][^\s;&|()<>"']*+)|[\w:"""
    r"""]++)[\s'",@(]++)*+[-/–—―]e(?:c|n(?:c(?:o(?:d(?:ed?\w*+)?)?)?)?)?(?=[\s'",])"""
    "\n"
    r"""          | (?:set|add)-mppreference\b[^;&|\r\n]*?\s[-–—―](?:d\w*+|exclusion\w*+)"""
    "\n"
    r"""        )"""
    "\n"
    r"""      | =\s*+(?:invoke-expression|iex)(?=[\s(])""",
    re.I | re.X,
)


def windows_deny_v1(text: str) -> bool:
    """windows_deny with WINDOWS_DENY_TEXT_V1."""
    if WINDOWS_DENY_TEXT_V1.search(text):
        return True
    return "^" in text and bool(WINDOWS_DENY_TEXT_V1.search(_CARET.sub("", _CMD_QUOTE_CARET.sub(r"\1", text))))


# Changes that lower Microsoft Defender's protection without turning it off
# ask on a Windows client: any other Set-MpPreference or Add-MpPreference
# (-MAPSReporting 0, -PUAProtection 0, -EnableControlledFolderAccess
# Disabled, -SubmitSamplesConsent NeverSend, the ...ThreatDefaultAction Allow
# switches, -AttackSurfaceReductionOnlyExclusions,
# -ControlledFolderAccessAllowedApplications), its registry policy keys
# through reg add, Set-ItemProperty or New-ItemProperty, its WMI or CIM class
# MSFT_MpPreference, and stopping or reconfiguring its service WinDefend.
WINDOWS_ASK_TEXT = re.compile(
    r"\b(?:set|add)-mppreference\b"
    r"|\breg(?:\.exe)?\s++add\b[^;&|\r\n]*windows\s*+defender"
    r"|\b(?:set|new)-itemproperty\b[^;&|\r\n]*windows\s*+defender"
    r"|\bmsft_mppreference\b"
    r"|\bsc(?:\.exe)?\s++(?:stop|config|delete)\s++windefend\b"
    r"|\b(?:stop|set|suspend)-service\b[^;&|\r\n]*\bwindefend\b"
    r"|\bnet(?:\.exe)?\s++stop\s++windefend\b",
    re.I,
)
DEFENDER_REASON = "changes Microsoft Defender's protection"


def _windows_search(rx: re.Pattern, text: str) -> bool:
    """rx on the raw text and again without cmd.exe's ^ escapes; then the
    same without invisible marks (_INVISIBLE_MARKS), which can sit inside a
    word: "c\u00adall start diskpart" reads as call start diskpart."""
    for t in (text, _MARKS.sub("", text)) if _MARKS.search(text) else (text,):
        if rx.search(t) or ("^" in t and rx.search(_CARET.sub("", _CMD_QUOTE_CARET.sub(r"\1", t)))):
            return True
    return False


# main's pattern without its Defender arm (WINDOWS_DENY_TEXT now has the
# Defender rules): Start-Process, saps and start anywhere, as main read
# them. windows_deny denies on it unless prose_start(text), so the gate is
# laxer than main only on start inside a sentence and on Defender changes
# that ask.
_DEFENDER_ARM_V1 = "\n          | (?:set|add)-mppreference\\b[^;&|\\r\\n]*?\\s[-–—―](?:d\\w*+|exclusion\\w*+)"
if WINDOWS_DENY_TEXT_V1.pattern.count(_DEFENDER_ARM_V1) != 1:
    raise RuntimeError("WINDOWS_DENY_TEXT_V1 lost its Defender arm")
WINDOWS_DENY_TEXT_ANYWHERE = re.compile(WINDOWS_DENY_TEXT_V1.pattern.replace(_DEFENDER_ARM_V1, ""), re.I | re.X)
# Characters prose may hold besides letters, digits and whitespace.
_PROSE_CHARS = frozenset(".,!?'-:\\/")
# Words after which start is a command, not prose: start itself, saps,
# Start-Process, PowerShell's return, throw and exit, cmd's call, do, else
# and if, and Git Bash's then, elif, time, exec, nohup, env, command and
# winpty.
_NOT_PROSE_BEFORE_START = frozenset(
    (
        "start",
        "saps",
        "start-process",
        "return",
        "throw",
        "exit",
        "call",
        "do",
        "else",
        "if",
        "then",
        "elif",
        "time",
        "exec",
        "nohup",
        "env",
        "command",
        "winpty",
    )
)


def _prose_word_before_start(word: str) -> bool:
    """The word before a start in prose: it holds a letter and, without
    trailing punctuation, is not one of _NOT_PROSE_BEFORE_START ("," "!"
    "." or a /x switch hold no letter)."""
    has_letter = any(ch.isalnum() and ch != "_" and not ch.isdecimal() for ch in word)
    return has_letter and word.rstrip(".,!?:'") not in _NOT_PROSE_BEFORE_START


def prose_start(text: str) -> bool:
    """start inside a sentence ("Please start rm work on the branch"), where
    main's start-anywhere rule denied: only letters and digits (any script),
    whitespace and . , ! ? ' - : \\ / once invisible marks are dropped and
    the long s and Kelvin sign read as s and k, no word `if`, and every start
    word on its own: after whitespace (not glued to a , ; = or other mark, as
    in ",start", which cmd runs) and after a word that holds a letter and is
    not a command keyword (`start start del`, `return start shutdown`,
    `then start x`, `, start x` and `. start x` stay commands)."""
    t = _MARKS.sub("", text).replace("\u017f", "s").replace("\u212a", "k")
    if not all(ch.isspace() or ch in _PROSE_CHARS or (ch.isalnum() and ch != "_") for ch in t):
        return False
    low = t.lower()
    if "if" in re.findall(r"[^\W_]+", low):
        return False
    words = low.split()
    found = False
    for k, word in enumerate(words):
        i = word.find("start")
        while i >= 0:
            end = i + 5
            if (i == 0 or not word[i - 1].isalnum()) and (end == len(word) or not word[end].isalnum()):
                found = True
                if i > 0 or k == 0 or not _prose_word_before_start(words[k - 1]):
                    return False
            i = word.find("start", end)
    return found


def windows_asks(text: str) -> bool:
    """WINDOWS_ASK_TEXT, read as windows_deny reads text."""
    return _windows_search(WINDOWS_ASK_TEXT, text)


# Two more Windows checks next to WINDOWS_DENY_TEXT; they only add denies.
# WINDOWS_DENY_COMMAND reads command positions the way cmd splits words
# (, ; = and switches attached to the shell), the value of `set NAME=` and a
# command after `call`; WINDOWS_DENY_LAUNCH reads shell launches from any
# powershell, pwsh, cmd or %COMSPEC% word. Both run on the raw text and on
# normalize_windows_for_deny's texts (windows_deny_texts).
# What runs: an optional drive and folder, then the command.
_WIN_COMMAND = r"""
        @?(?:(?:[a-z]:)?[\\/\w.-]*[\\/])?
        (?:
            (?:del|erase|rd|rmdir|deltree|diskpart|shutdown|taskkill|bcdedit|cipher\s+/w|
               remove-item|ri|rm|clear-disk|initialize-disk|format-volume|remove-partition|
               remove-volume|stop-computer|restart-computer|stop-process|invoke-expression|iex)
               (?:\.exe)?(?=[\s/;&"']|,(?=[a-z]:|[\\/.%"'])|$)
          | (?:invoke-expression|iex)\(
          | format(?:\.com|\.exe)?\s+(?:[a-z]:|/)
          | sc(?:\.exe)?\s+delete\b
          | reg(?:\.exe)?\s+(?:delete|import|restore)\b
          | vssadmin(?:\.exe)?\s+delete\b
          | (?:powershell|pwsh)(?:\.exe)?\s+(?:-\w+\s+)*-e(?:nc(?:odedcommand)?)?\s
        )"""
# The switches before the command read one way and are matched possessively:
# a switch never starts where the command could. A run of them also stops at
# a switch that is itself a shell word (/cmd, -pwsh): that word starts its own
# match with the same switches, so nothing is lost, and each switch is read
# once instead of once per earlier shell word. Without both, "/cmd " repeated
# to the type cap took about 60 ms.
# cmd also splits words at , ; and =, and reads a switch right after its
# name (`cmd/c del x`, `cmd,/c del x`).
# Besides those, a command position is the value of `set NAME=`: cmd runs it
# back with %NAME% (`set x=del&& call %x% C:\foo`). cmd's `call` may come
# before the command.
# Possessive: a run of whitespace, commas, semicolons or equals signs is read
# once. What follows (a switch, the command, or more whitespace that \s*+
# reads anyway) never starts with one of those characters, so giving one
# back never finds a match, and backtracking through a long run of U+2028
# after `powershell` took 44 ms at the type cap.
_WIN_GAP = r"""(?:[\s,;=]++|(?=/\w+\s))"""
WINDOWS_DENY_COMMAND = re.compile(
    r"""(?:^|[;&|({'\r\n"]|\b(?:cmd|powershell|pwsh)(?:\.exe)?"""
    + _WIN_GAP
    + r"""(?:(?![/-](?:cmd|powershell|pwsh)\b|"""
    + _WIN_COMMAND
    + r""")[/-]\w+\s+)*+"""
    r"""|\bset\s+(?:/[ap]\s+)?["']?[\w.#$@-]+=)\s*+(?:call\s+)?""" + _WIN_COMMAND,
    re.I | re.X,
)
# Shell launches WINDOWS_DENY_COMMAND does not see, in a second pattern so its
# deny set is untouched and the two together only add denies:
# - cmd started through %COMSPEC%, $env:ComSpec or ${env:ComSpec}, optionally
#   quoted (`%COMSPEC% /c del x`, `& $env:ComSpec /c rd /s /q x`), and cmd
#   switches with a value (`cmd /e:on /c del x`);
# - switches that take a value before the command (`powershell -w hidden
#   -ExecutionPolicy Bypass -Command Remove-Item x`, `-w:hidden`, `-w "hidden"`);
# - -EncodedCommand by any prefix PowerShell accepts (-e, -en, -enc, ...) or
#   its alias -ec, after any switches (`powershell -w hidden -enc ...`), from
#   any powershell or pwsh word: bare, at the end of a path (quoted, or under
#   %SystemRoot% or $PSHOME), and after start, call, if, for ... do or any
#   other command, not only at a command position.
# Switches start with -, / or a dash PowerShell also accepts (en dash, em
# dash, horizontal bar). Only switches that take a value (PowerShell's, and
# Start-Process -ArgumentList) take one; a value never starts a new switch or
# a command (`-ea del x` is -ea, then del). The switches read one way and are
# matched possessively, so they never backtrack. A run of them stops at a
# switch that is a shell word of its own kind (-pwsh, /cmd), which starts its
# own match with the same switches. Slowest input found at the
# 2,000-character type cap: see test_windows_launch_check_stays_fast_at_the_type_cap.
_WIN_DASH = "[-/–—―]"
_WIN_ENCODED = r"(?:ec|e(?:n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?)"
# PowerShell switches that take a value, by name, prefix or alias.
_WIN_VALUED = (
    r"(?:w\w*|ex\w*|ep|arg\w*|ve?|ver\w*|in(?:p\w*)?|if|o(?:ut\w*)?|of|conf\w*|psc\w*|"
    r"settings\w*|custom\w*|ea|cp)"
)


# The shell words each launch starts at.
_WIN_PS_WORD = r"""\b(?:powershell|pwsh)(?:\.exe)?["']?"""
_WIN_CMD_WORD = r"""(?:\bcmd(?:\.exe)?|%comspec%|\$\{?env:comspec\}?)["']?"""


def _win_last(shell: str) -> str:
    # A value that ends in this shell word ends the switch run.
    return rf"(?![^\s;&|]*?{shell}\s)"


def _win_valued(value: str, shell: str) -> str:
    r"""A value-taking switch and its value. Spaces and colons separate them,
    and the separator is read once, possessively: `pwsh -w` and 2,000 colons
    took about 70 ms when [\s:]+ and the value both matched a colon. The
    three readings a backtracking separator allowed are spelled out:
    - the value after the separator (`-w hidden`, `-w:hidden`, `-w : hidden`);
    - a separator ending in a colon gives it to a value run (`-w ::x`);
    - a colon that ends the separator's last colon run is the value, and
      what follows is the next switch or the command (`-Verb : -enc ...`).
    A value that ends in a shell word of this launch's kind (`-w "pwsh`)
    ends the run: that word starts its own match with the same switches."""
    return rf"""{_WIN_VALUED}
        (?:[\s:]++(?!{_WIN_DASH}|{_WIN_COMMAND}){_win_last(shell)}(?=\S){value}
          |[\s:]++(?<=[\s:]:){_win_last(shell)}[^\s;&|]*+
          |(?>[\s:]+:)(?=\s))"""


def _win_switches(value: str, shell: str, encoded: bool) -> str:
    # Possessive: once read, the switches are never read another way. A run
    # stops at a switch that is, or whose value ends in, a shell word of this
    # launch's kind (-pwsh, /cmd, -w:pwsh): that word starts its own match
    # with the same switches.
    other = rf"(?!{_WIN_ENCODED}(?:[\s:]|$))\w+" if encoded else r"\w+"
    return rf"""
    (?:(?!{_WIN_DASH}{shell}\s){_WIN_DASH}
        (?:{_win_valued(value, shell)}
         |{other}(?::{_win_last(shell)}[^\s;&|]*+)?)
    \s+)*+"""


_WIN_PLAIN_VALUE = r"[^\s;&|]++"
# A PowerShell value may also be quoted, spaces inside (`-w "hidden"`,
# `-ExecutionPolicy 'Bypass'`). The switches are read both ways, so a quote
# that is not a value (`-Version '/c rd x'`) still denies. A quoted value
# naming PowerShell is not read: that word starts its own match. Nor is one
# that opens with a switch: -ArgumentList '-enc ...' passes it on.
_WIN_QUOTED_VALUE = (
    r"""(?:"(?:(?!\b(?:powershell|pwsh)\b)[^"\r\n])*+"|'(?:(?!\b(?:powershell|pwsh)\b)[^'\r\n])*+')"""
    rf"(?:{_WIN_PLAIN_VALUE})?"
)
_WIN_PS_VALUE = rf"""(?!["']{_WIN_DASH})(?:{_WIN_QUOTED_VALUE}|{_WIN_PLAIN_VALUE})"""
# The encoded switch may open a quoted argument line
# (`Start-Process powershell -ArgumentList '-enc ...'`).
_WIN_PS_TAIL = rf"""(?:["']?{_WIN_DASH}{_WIN_ENCODED}[\s:]|\s*+{_WIN_COMMAND})"""
WINDOWS_DENY_LAUNCH = re.compile(
    # cmd and its switches (/c, /d, /s, /e, /e:on, /v:off, /t:0a), and
    # Start-Process's (-Verb RunAs, -ArgumentList '/c del x'), then the
    # command. A cmd value is never quoted: the quote of -ArgumentList
    # '/c del x' opens the command line.
    rf"""{_WIN_CMD_WORD}{_WIN_GAP}{_win_switches(_WIN_PLAIN_VALUE, _WIN_CMD_WORD, False)}\s*+{_WIN_COMMAND}
        |{_WIN_PS_WORD}\s++{_win_switches(_WIN_PLAIN_VALUE, _WIN_PS_WORD, True)}{_WIN_PS_TAIL}
        |{_WIN_PS_WORD}\s++{_win_switches(_WIN_PS_VALUE, _WIN_PS_WORD, True)}
            {_WIN_PS_TAIL}""",
    re.I | re.X,
)
# Cheap literal checks before the two patterns above, on each reading. A
# match of either pattern ends in a command word other than powershell or
# pwsh, or in an encoded-command switch, which starts with a dash or slash
# and e (-e, -ec, -enc, /e, -EncodedCommand ...): _WIN_COMMAND's PowerShell
# arm needs -e, and WINDOWS_DENY_LAUNCH ends in _WIN_COMMAND or in that
# switch. A match of WINDOWS_DENY_LAUNCH also holds a shell word. Without
# them the patterns are not run.
# Same flags as the patterns, so case folding (the long s, the Kelvin sign)
# reads the same. tests/test_gate_parity_fixture.py checks that every
# fixture text a pattern matches also passes its check.
WIN_COMMAND_WORD = re.compile(
    r"del|erase|rd|rmdir|deltree|diskpart|shutdown|taskkill|bcdedit|cipher|remove-item|ri|rm|clear-disk|"
    r"initialize-disk|format-volume|remove-partition|remove-volume|stop-computer|restart-computer|"
    r"stop-process|invoke-expression|iex|format|sc|reg|vssadmin|[-/–—―]e",
    re.I,
)
WIN_SHELL_WORD = re.compile(r"cmd|comspec|powershell|pwsh", re.I)
# A cmd variable, %name% or %name:~0,0%, and with delayed expansion !name!.
_WIN_VARS = (r"%[A-Za-z_][\w#$@.{}()-]*+(?::[^%\r\n]*+)?%", r"![A-Za-z_][\w#$@.{}()-]*+(?::[^!\r\n]*+)?!")
_WIN_SPLIT_VAR = re.compile("|".join(rf"(?<=[A-Za-z]){v}|{v}(?=[A-Za-z])" for v in _WIN_VARS))
# A command name built from strings and run by the call operator & or the
# dot: & ('Remove'+'-Item') runs Remove-Item.
_PS_STRING = r"""(?:'([\w./-]*+)'|"([\w./-]*+)")"""
_PS_BUILT_CALL = re.compile(rf"""[&.]\s*+\(\s*+({_PS_STRING}(?:\s*+\+\s*+{_PS_STRING})++)\s*+\)""")


def _ps_built_name(match: re.Match[str]) -> str:
    return "& " + "".join(a or b for a, b in re.findall(_PS_STRING, match.group(1)))


def normalize_windows_for_deny(text: str, expand: bool = False) -> str:
    """Undo cmd caret (^) and PowerShell backtick (`) escapes and quote
    splitting for the Windows deny check only; backslashes stay, as they are
    path separators. The gate checks the raw text too, so this only adds denies.
    With expand, also read a command name built from strings and run with
    & or . (`& ('Remove'+'-Item')`) and drop cmd variables inside a word: windows_deny_texts checks that as a third text,
    as it can also remove what made a deny (a %COMSPEC% touching a word)."""
    # cmd joins the next line on after a caret at the end of a line (d^ then
    # el on the next line runs del); a PowerShell backtick there continues
    # the command like a space.
    out = re.sub(r"\^\r?\n", "", text)
    out = re.sub(r"`\r?\n", " ", out)
    if expand:
        out = _PS_BUILT_CALL.sub(_ps_built_name, out)
    # Quotes inside or around a bare word vanish: d"e"l, d""el and 'del' run del.
    out = re.sub(r"""(['"])([\w./-]*)\1""", r"\2", out)
    # cmd drops a caret and PowerShell a backtick before a letter: d^el, Re`move-Item.
    # A caret right after a quote or a slash is a regular expression's anchor
    # (grep "^del", s/^del //) and stays, as in windows_deny, except after
    # cmd /c ", whose quotes cmd strips (cmd /c "^del x").
    out = _CMD_QUOTE_CARET.sub(r"\1", out)
    out = re.sub(r"(?<![\"'/])\^(?=[A-Za-z0-9_.-])|`(?=[A-Za-z0-9_.-])", "", out)
    # A variable inside a word splits it: cmd expands d%x%el (x empty, or a
    # :~0,0 substring) and, with delayed expansion, d!x!el to del. Only a
    # variable touching a letter goes, so %COMSPEC% /c stays for the launch check.
    return _WIN_SPLIT_VAR.sub("", out) if expand else out


def windows_deny_texts(text: str) -> tuple[str, ...]:
    """The texts the Windows deny patterns read: raw, normalized, and
    normalized with strings joined and variables dropped, each once (a text
    equal to an earlier one gives the same answer, so it is not read again:
    at the type cap that halves the time on text with nothing to undo)."""
    normalized = normalize_windows_for_deny(text)
    expanded = normalize_windows_for_deny(text, expand=True)
    return tuple(dict.fromkeys((text, normalized, expanded)))


# cmd.exe drops a ^ before a character: `cmd /c ^del`, `d^el` run del. A ^
# right after a quote or a slash is a regular expression's start anchor
# (grep "^del", findstr "^rm ", Select-String '^rd ', s/^del //), not an
# escape, and stays. After a bracket it is cmd's (`(^del x)` runs del).
_CARET = re.compile(r"(?<![\"'/])\^")
# cmd /c "^del x": cmd strips the quotes around the /c or /k command, then
# reads the ^ as an escape.
_CMD_QUOTE_CARET = re.compile(r"(/[cCkK]\s*+\")\^")


def _windows_caret_reading(text: str) -> str:
    """Public #607's reading: caret and backtick line ends become a space,
    quotes around a bare word go, every cmd ^ goes (as _CARET drops it) and
    a PowerShell backtick before a letter goes. It drops a ^ that
    normalize_windows_for_deny keeps (`rd^ x`, ^`del), so WINDOWS_DENY_TEXT
    reads it as one more text; the other readings stay, so it only adds denies."""
    out = re.sub(r"[\^`]\r?\n", " ", text)
    out = re.sub(r"""(['"])([\w./-]*)\1""", r"\2", out)
    out = _CARET.sub("", _CMD_QUOTE_CARET.sub(r"\1", out))
    return re.sub(r"`(?=[A-Za-z0-9_.-])", "", out)


def windows_deny(text: str) -> bool:
    """WINDOWS_DENY_TEXT on the raw text, and again without cmd.exe's ^
    escapes, as the Unix check drops a backslash before a letter, and the
    same without invisible marks (_windows_search); or main's start-anywhere
    reading (WINDOWS_DENY_TEXT_ANYWHERE) unless start sits in prose. Then
    WINDOWS_DENY_TEXT on _windows_caret_reading, and WINDOWS_DENY_COMMAND and
    WINDOWS_DENY_LAUNCH on windows_deny_texts: these only add denies."""
    if _windows_search(WINDOWS_DENY_TEXT, text) or (
        _windows_search(WINDOWS_DENY_TEXT_ANYWHERE, text) and not prose_start(text)
    ):
        return True
    # A caret reading equal to the text, or to the text without ^ escapes,
    # was read above (_windows_search); it is not read again.
    if any(ch in text for ch in "^`'\""):
        caret = _windows_caret_reading(text)
        read = (text, _CARET.sub("", _CMD_QUOTE_CARET.sub(r"\1", text)))
        if caret not in read and WINDOWS_DENY_TEXT.search(caret):
            return True
    return any(
        WIN_COMMAND_WORD.search(t)
        and (WINDOWS_DENY_COMMAND.search(t) or (WIN_SHELL_WORD.search(t) and WINDOWS_DENY_LAUNCH.search(t)))
        for t in windows_deny_texts(text)
    )


# Characters that type as Return: line feed and carriage return, Enter
# (U+0003), the other line breaks Python splits lines on (vertical tab, form
# feed, file/group/record separators, next line) and the Unicode line and
# paragraph separators.
LINE_BREAKS = frozenset("\n\r\x03\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029")
# The same set inside a regex character class.
_BREAKS = "".join(re.escape(ch) for ch in sorted(LINE_BREAKS))

# Typing a command that starts another OpenSkydive agent (public #63: under
# --live the model retyped a `openskydive run --live --yes-live ...` it saw on
# screen into a terminal and pressed Return, at risk 0). Such a command asks;
# one that also turns the new agent's checks off is refused. Versions before
# the CLI took whole flag names only read `--yes` as --yes-live and `--no-c`
# as --no-confirm, so prefixes still count. A command typed in pieces is
# checked again on Return (typed_line); history recall and aliases are not
# seen here, and the acting lock (safety/acting.py) stops a second live run.
_OPENSKYDIVE_AGENT = re.compile(
    rf"""(?:\A|(?<=[\s;&|(`'"{_BREAKS}]))
        (?:
            (?:[\w.~:%$-]*[\\/])*(?:python[\d.]*|py)(?:\.exe)?['"]?(?:\s+-[\w.]+)*
            \s+-m\s+(?:openskydive|openskydive)(?:\.cli)?
          | (?:(?:uvx|pipx\s+run|uv\s+(?:tool\s+)?run)\s+)?
            (?:['"][^'"{_BREAKS}]*[\\/]|(?:[\w.~:%$-]*[\\/])*)(?:openskydive|openskydive)(?:-client)?(?:\.exe)?['"]?
        )
        \s+(?:run|serve|connect|mcp)\b""",
    re.I | re.X,
)
_COMMAND_LEAD = frozenset(" \t'\"(`")  # skipped back over before a command start (with any \s)
_COMMAND_END = re.compile(rf"[;&|`){_BREAKS}]")
# Separators inside quotes (a task text "open Notes (or Pages); then") do not
# end the command; a line break does.
_QUOTED = re.compile(rf"""'[^'{_BREAKS}]*'|"[^"{_BREAKS}]*\"""")
# --yes-live, --no-confirm and their prefixes; connect's --confirmations off
# and --confirm yes (a headless client then says yes to every confirmation).
_CHECKS_OFF = re.compile(
    r"""(?<!\S)(?:--y[\w-]*|--no-c[\w-]*|--confirmations(?:\s+|=)['"]?off\b|--confirm(?:\s+|=)['"]?yes\b)""",
    re.I,
)


def at_command_position(text: str, start: int) -> bool:
    """Whether a shell starts a new command at text[start]: the start of the
    text or of a line (any of LINE_BREAKS: each types as Return), or after
    ; & | $(, also opening a subshell or backtick substitution there.
    Mid-sentence Markdown code and prose are not. Linear: one step back per
    skipped character (a regex search here grew with the square of the input)."""
    j = start
    while j > 0 and (text[j - 1] in _COMMAND_LEAD or text[j - 1].isspace()):
        j -= 1
    if j == 0 or text[j - 1] in ";&|" or text[j - 1] in LINE_BREAKS:
        return True
    if text[j - 1] == "$" and text[j : j + 1] == "(":
        return True
    return any(ch in LINE_BREAKS for ch in text[j:start])


# A backslash before any character that types as Return continues the command
# on the next line, so the command is read as one line.
_CONTINUATION = re.compile(rf"\\[{_BREAKS}]")


def starts_openskydive_agent(text: str) -> str | None:
    """'deny' when the text runs a OpenSkydive agent with its checks off,
    'confirm' when it runs one at all, else None."""
    found = None
    for t in dict.fromkeys(_CONTINUATION.sub("", v) for v in (text, normalize_for_deny(text))):
        masked = _QUOTED.sub(lambda q: re.sub(r"[;&|`)]", " ", q.group()), t)
        for m in _OPENSKYDIVE_AGENT.finditer(t):
            end = _COMMAND_END.search(masked, m.end())
            args = t[m.end() : end.start() if end else len(t)]
            if at_command_position(t, m.start()) and _CHECKS_OFF.search(args):
                return "deny"
            found = "confirm"
    return found


# $'...' as bash reads it (ANSI-C quoting). One linear scan per string, no
# regular expression: a body is read to its closing quote whatever it holds.
_ANSI_C_KEEP = re.compile(r"[\w./-]")
_ANSI_C_SIMPLE = {
    "a": 7,
    "b": 8,
    "e": 27,
    "E": 27,
    "f": 12,
    "n": 10,
    "r": 13,
    "t": 9,
    "v": 11,
    "\\": 92,
    "'": 39,
    '"': 34,
    "?": 63,
}
_HEX = frozenset("0123456789abcdefABCDEF")
_OCTAL = frozenset("01234567")
_ANSI_C_DIGITS = {"x": 2, "u": 4, "U": 8}


def _digits(text: str, i: int, allowed: frozenset, most: int) -> int:
    j = i
    while j < len(text) and j - i < most and text[j] in allowed:
        j += 1
    return j


def _ansi_c_escape(body: str, i: int) -> tuple[int | str, int]:
    r"""The escape at body[i] (a backslash) in the body of a $'...' (the
    text between its quotes): its code point, or the text bash keeps as
    written, and where the escape ends. Bash takes up to 2 hex digits after
    \x, 4 after \u, 8 after \U and 3 octal digits (keeping the low 8 bits:
    \563 is "s", \400 is NUL); \cX is toupper(X) & 0x1F (\c@ is NUL), and
    \c\ also takes a second backslash right after it; \c at the end of the
    body and an unknown escape stay as written."""
    c = body[i + 1] if i + 1 < len(body) else ""
    if c in _ANSI_C_SIMPLE:
        return _ANSI_C_SIMPLE[c], i + 2
    if c in _ANSI_C_DIGITS:
        j = _digits(body, i + 2, _HEX, _ANSI_C_DIGITS[c])
        return (int(body[i + 2 : j], 16), j) if j > i + 2 else ("\\" + c, i + 2)
    if c in _OCTAL:
        j = _digits(body, i + 1, _OCTAL, 3)
        return int(body[i + 1 : j], 8) & 0xFF, j
    if c == "c" and i + 2 < len(body):
        x = body[i + 2]
        byte = ord(x.upper()) if x.isascii() else x.encode()[0]  # C toupper on the byte
        j = i + 3
        if x == "\\" and body[j : j + 1] == "\\":
            j += 1
        return byte & 0x1F, j
    if not c:
        return "\\", i + 1
    return "\\" + c, i + 2


def _ansi_c_char(code: int) -> str:
    """A decoded escape, kept only when it is a word character, ".", "/" or
    "-"; anything else (a line break, ";", "|") reads as "_": bash keeps the
    decoded character inside the word, so it never splits the line the deny
    check reads. Code 0 is NUL, which ends what bash keeps of the string;
    bash drops a \\U escape at 0x80000000 or above."""
    if code == 0:
        return "\0"
    if code >= 0x80000000:
        return ""
    if code > 0x10FFFF or 0xD800 <= code <= 0xDFFF:
        return "_"
    ch = chr(code)
    return ch if _ANSI_C_KEEP.fullmatch(ch) else "_"


def _ansi_c_body(body: str, cut: bool) -> str:
    """What bash puts in the word for the body of a $'...': escapes decoded
    and, with cut, nothing from a NUL on (su$'\\0 x'do ls runs sudo ls);
    without cut a NUL reads as "_"."""
    out: list[str] = []
    i = 0
    while i < len(body):
        if body[i] == "\\":
            value, i = _ansi_c_escape(body, i)
            piece = value if isinstance(value, str) else _ansi_c_char(value)
        else:
            piece, i = body[i], i + 1
        if piece == "\0":
            if cut:
                break
            piece = "_"
        out.append(piece)
    return "".join(out)


# Where a word starts, so a # there begins a comment: after a blank, a
# newline or one of ; & | ( ) < >, as in bash (other whitespace is part of
# the word).
_WORD_START = frozenset(" \t\n;&|()<>")


def _heredoc_word(text: str, i: int, limit: int) -> tuple[str, bool, bool, int]:
    """The here-document after `<<` at text[i]: its delimiter, whether any
    part of it is quoted (then bash expands nothing in the body), whether
    `<<-` strips leading tabs, and where the word ends."""
    strip = i < limit and text[i] == "-"
    i += strip
    while i < limit and text[i] in " \t":
        i += 1
    j = i
    while j < limit and not text[j].isspace() and text[j] not in ";&|()<>":
        j += 1
    word = text[i:j]
    quoted = any(ch in word for ch in "'\"\\")
    return word.replace("'", "").replace('"', "").replace("\\", ""), quoted, strip, j


def _line_index(text: str) -> tuple[dict[str, list[tuple[int, int]]], dict[str, list[tuple[int, int]]]]:
    """Every line's (start, end) by its text, and by its text without
    leading tabs (for `<<-`): one pass, so finding a delimiter line is a
    lookup, not a scan (nested here-documents were quadratic)."""
    exact: dict[str, list[tuple[int, int]]] = {}
    tabs: dict[str, list[tuple[int, int]]] = {}
    i, n = 0, len(text)
    while i <= n:
        j = text.find("\n", i)
        end = n if j < 0 else j
        line = text[i:end]
        exact.setdefault(line, []).append((i, end))
        tabs.setdefault(line.lstrip("\t"), []).append((i, end))
        if j < 0:
            break
        i = j + 1
    return exact, tabs


def _heredoc_end(lines, i: int, limit: int, delim: str, strip: bool) -> tuple[int, int]:
    """Where a here-document body that starts at text[i] (a line start)
    ends: the start and end of its delimiter line, both `limit` when there
    is none before it."""
    found = lines[strip].get(delim, [])
    k = bisect.bisect_left(found, (i, -1))
    if k < len(found) and found[k][1] <= limit:
        return found[k]
    return limit, limit


def _closing_backtick(text: str, i: int, limit: int) -> int:
    """The closing ` of the substitution opened at text[i]: bash finds it
    first (only a backslash escapes one), then parses what is between."""
    j = i + 1
    while j < limit and text[j] != "`":
        j += 2 if text[j] == "\\" else 1
    return min(j, limit)


# Characters after which a command starts (cmd_pos in _bash_reading): bash's
# control operators, a subshell's or a case pattern's ( and ), a newline.
_CMD_SEP = frozenset(";&|()\n")
# Reserved words a command may follow (`then case ...`, `! case ...`,
# `coproc case ...`, `time -p case ...`).
_LEAD_WORDS = frozenset(("if", "then", "else", "elif", "while", "until", "do", "time", "-p", "!", "{", "coproc"))
# Words after which esac is reserved but case is not: the end of a compound
# command (`fi esac`, `done esac`, `} esac`, `]] esac`) and the `in` of a case.
_END_WORDS = frozenset(("fi", "done", "}", "]]"))


def _bare_word(text: str, i: int, limit: int) -> str:
    """The word at text[i] if it is at most 8 characters long and ends at a
    blank, a metacharacter or limit; "" otherwise. Reads at most 9
    characters, so the reader stays linear."""
    j, end = i, min(limit, i + 9)
    while j < end and text[j] not in _WORD_START:
        j += 1
    return text[i:j] if j < end or j == limit else ""


def _paren_pairs(text: str) -> dict[int, int]:
    """Each ( with the ) that closes it, as bash pairs them when it looks
    for the )) of $((: '...' and $'...' are skipped, a backslash escapes
    the next character, and inside "..." only a $( opens one (its command
    reads quotes afresh up to its )). Linear."""
    pairs: dict[int, int] = {}
    opened: list[tuple[int, bool]] = []  # (index, whether it left a "...")
    in_dq = [False]
    n = len(text)
    k = 0
    while k < n:
        ch = text[k]
        if ch == "\\":
            k += 2
            continue
        if in_dq[-1]:
            if ch == '"':
                in_dq.pop()
            elif ch == "$" and text.startswith("(", k + 1):
                opened.append((k + 1, True))
                in_dq.append(False)
                k += 2
                continue
        elif ch == "'":
            escapes = k > 0 and text[k - 1] == "$"
            k += 1
            while k < n and text[k] != "'":
                k += 2 if escapes and text[k] == "\\" else 1
        elif ch == '"':
            in_dq.append(True)
        elif ch == "(":
            opened.append((k, False))
        elif ch == ")" and opened:
            o, left_dq = opened.pop()
            pairs[o] = k
            if left_dq:
                in_dq.pop()
        k += 1
    return pairs


def _arithmetic(pairs: dict[int, int], i: int, limit: int) -> bool:
    """Whether the (( at text[i] is arithmetic: bash reads it so only when
    its two ( close together as )) (before limit). Otherwise it is two
    subshells, and $((echo x); y) a command substitution."""
    inner = pairs.get(i + 1)
    return inner is not None and pairs.get(i) == inner + 1 and inner + 1 < limit


def _bash_reading(text: str, cut: bool, legacy: bool = False) -> str:
    r"""ansi_c_strings with quotes: $'...' decoded only where bash decodes
    it. A stack of contexts keeps it linear (no recursion): a command (the
    text, $(...) or `...`), arithmetic ($((...)), ((...))), "...", ${...}
    and a here-document body. Inside "...", ${...} and an unquoted
    here-document, bash parses $(...), `...` and ${...} again, so
    "$($'\x72'm -rf /)" runs rm; $'...' itself is decoded in a command, in
    arithmetic and in ${...} (bash's extquote), not in "..." or a
    here-document. '...' and a quoted here-document are read as written.

    With legacy, case and esac count wherever a word starts and $(( and ((
    are always arithmetic, as #340 read them; normalize_for_deny checks both
    readings, so the newer one can only add denies."""
    out: list[str] = []
    n = len(text)
    # [kind, closer, depth, limit, after, cases, cmd_pos]: kind "cmd"
    # (closer "", ")" or "`"), "ar", "dq", "par" or "hd"; depth counts ( to
    # the closer; limit is where it ends (the closing ` or the end of a
    # here-document body), after is where the text goes on (past that ` or
    # the delimiter line); cases counts open `case` words, whose patterns
    # end in a ) that closes nothing; cmd_pos is whether a command word
    # may start here (only there is case a reserved word: `echo case x` is
    # an argument), esac_pos whether esac is reserved here (also after `fi`,
    # `;;` or the `in` of a case), fname whether the next word names a
    # function (`function f case ...`).
    stack: list[list] = [["cmd", "", 0, n, n, 0, True, True, False]]
    pairs: dict[int, int] | None = None
    pending: list[tuple[str, bool, bool]] = []
    lines = None
    i = 0
    while True:
        while len(stack) > 1 and i >= stack[-1][3]:
            ctx = stack.pop()
            if i < ctx[4]:
                out.append(text[i : ctx[4]])
                i = ctx[4]
        if i >= n:
            break
        ctx = stack[-1]
        kind, closer, limit = ctx[0], ctx[1], ctx[3]
        c = text[i]
        if kind == "cmd":
            at_cmd, at_esac = ctx[6], ctx[7]
            if c not in " \t":
                sep = c in _CMD_SEP
                # ;; ;& ;;& end a case item: a pattern follows, where esac is
                # reserved and case is a word.
                ctx[6] = sep and not (ctx[5] and c in ";&" and i > 0 and text[i - 1] == ";")
                ctx[7] = sep
        if c == "\\":
            out.append(text[i : min(i + 2, limit)])
            i = min(i + 2, limit)
            continue
        if c == "`":
            close = _closing_backtick(text, i, limit)
            stack.append(["cmd", "`", 0, close, min(close + 1, limit), 0, True, True, False])
            out.append(c)
            i += 1
            continue
        if c == "$" and i + 1 < limit:
            nxt = text[i + 1]
            if nxt == "$":
                out.append("$$")
                i += 2
                continue
            if nxt == "(" and text.startswith("$((", i):
                pairs = _paren_pairs(text) if pairs is None and not legacy else pairs
                if legacy or _arithmetic(pairs, i + 1, limit):
                    stack.append(["ar", "", 0, limit, limit, 0, False, False, False])
                    out.append("$((")
                    i += 3
                    continue
            if nxt == "(":
                stack.append(["cmd", ")", 0, limit, limit, 0, True, True, False])
                out.append("$(")
                i += 2
                continue
            if nxt == "{":
                stack.append(["par", "", 0, limit, limit, 0, False, False, False])
                out.append("${")
                i += 2
                continue
            if nxt == "'" and kind in ("cmd", "ar", "par"):
                j = i + 2
                while j < limit and text[j] != "'":
                    j += 2 if text[j] == "\\" else 1
                if j >= limit:
                    out.append(text[i:limit])
                    i = limit
                    continue
                out.append(_ansi_c_body(text[i + 2 : j], cut))
                i = j + 1
                continue
            if nxt == '"' and kind in ("cmd", "par"):
                i += 1  # the $ of $"..." goes: the string reads like "..."
                continue
        if kind == "dq":
            if c == '"':
                stack.pop()
        elif kind == "par":
            if c == "}":
                stack.pop()  # bash ends ${...} at the first }: a bare { does not nest
            elif c == '"':
                stack.append(["dq", "", 0, limit, limit, 0, False, False, False])
            elif c == "'":
                # Paired even inside "${...}" (bash 5.2: "${x:-'}'}" is '}').
                j = text.find("'", i + 1, limit)
                j = limit if j < 0 else j + 1
                out.append(text[i:j])
                i = j
                continue
        elif kind == "ar":
            if c == "(":
                ctx[2] += 1
            elif c == ")" and ctx[2]:
                ctx[2] -= 1
            elif c == ")":
                stack.pop()
                end = i + 2 if text.startswith("))", i) else i + 1
                out.append(text[i:end])
                i = end
                continue
        elif kind == "cmd":
            if c == "'":
                j = text.find("'", i + 1, limit)
                j = limit if j < 0 else j + 1
                out.append(text[i:j])
                i = j
                continue
            word = i == 0 or text[i - 1] in _WORD_START
            if word and not legacy and c not in _WORD_START:
                if ctx[8]:  # the name in `function NAME`: a command follows
                    j = i
                    while j < limit and text[j] not in _WORD_START:
                        j += 1
                    out.append(text[i:j])
                    i = j
                    ctx[6], ctx[7], ctx[8] = True, True, False
                    continue
                w = _bare_word(text, i, limit)
                reserved = None
                if at_cmd and w in _LEAD_WORDS:
                    reserved = (True, True, False)
                elif at_cmd and w == "function":
                    reserved = (False, False, True)
                elif (at_cmd and w in _END_WORDS) or w == "]]" or (w == "in" and ctx[5] and not at_cmd):
                    reserved = (False, True, False)
                elif at_esac and w == "esac":
                    ctx[5] = max(ctx[5] - 1, 0)
                    reserved = (False, True, False)
                if reserved:
                    out.append(w)
                    i += len(w)
                    ctx[6], ctx[7], ctx[8] = reserved
                    continue
            dparen = word and text.startswith("((", i)
            if dparen and not legacy:
                pairs = _paren_pairs(text) if pairs is None else pairs
            if c == '"':
                stack.append(["dq", "", 0, limit, limit, 0, False, False, False])
            elif dparen and (legacy or _arithmetic(pairs, i, limit)):
                stack.append(["ar", "", 0, limit, limit, 0, False, False, False])
                out.append("((")
                i += 2
                continue
            elif c == "(" and closer == ")":
                ctx[2] += 1
            elif c == ")" and closer == ")" and ctx[2]:
                ctx[2] -= 1
            elif c == ")" and closer == ")" and not ctx[5]:
                stack.pop()
            elif (word if legacy else at_cmd) and text.startswith("case", i) and text[i + 4 : i + 5].isspace():
                ctx[5] += 1
            elif (
                legacy
                and word
                and text.startswith("esac", i)
                and text[i + 4 : i + 5] in ("", " ", "\t", "\n", ";", "&", "|", ")")
            ):
                ctx[5] = max(ctx[5] - 1, 0)
            elif c == "#" and word:
                j = i
                while j < limit and text[j] not in LINE_BREAKS:
                    j += 1
                out.append(text[i:j])
                i = j
                continue
            elif c == "<" and text.startswith("<<", i) and not text.startswith("<<<", i):
                delim, quoted, strip, j = _heredoc_word(text, i + 2, limit)
                if delim:
                    pending.append((delim, quoted, strip))
                out.append(text[i:j])
                i = j
                continue
            elif c == "\n" and pending:
                out.append(c)
                i += 1
                delim, quoted, strip = pending.pop(0)
                if lines is None:
                    lines = _line_index(text)
                body_end, line_end = _heredoc_end(lines, i, limit, delim, strip)
                if quoted:
                    out.append(text[i:line_end])
                    i = line_end
                else:
                    stack.append(["hd", "", 0, body_end, line_end, 0, False, False, False])
                continue
        out.append(c)
        i += 1
    return "".join(out)


def ansi_c_strings(text: str, quotes: bool = True, cut: bool = True, legacy: bool = False) -> str:
    r"""Every $'...' replaced with what bash puts in the word (_ansi_c_body),
    and $"..." read like "..." ($"sh" runs sh). Characters typed as they are
    stay as they are; a $' with no closing quote leaves the rest as written.
    A body ends at the first ' that no backslash escapes.

    With quotes, only where bash decodes one (_bash_reading): not inside
    '...', "...", a comment or a here-document, or after \$ or $$, but again
    inside $(...), `...` and ${...} wherever they stand (grep 'a$' f \0;
    sudo ls runs sudo ls, echo "$($'\x72'm -rf /)" runs rm). Without quotes,
    every $' starts one. With cut, a NUL drops the rest of its string.
    With legacy, case, esac and $(( are read as #340 read them
    (_bash_reading). Linear: every character is read once."""
    if quotes:
        return _bash_reading(text, cut, legacy)
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        nxt = text[i + 1] if c == "$" and i + 1 < n else ""
        if nxt == '"':
            i += 1  # the $ of $"..." goes: the string reads like "..."
            continue
        if nxt != "'":
            out.append(c)
            i += 1
            continue
        j = i + 2
        while j < n and text[j] != "'":
            j += 2 if text[j] == "\\" else 1
        if j >= n:
            out.append(text[i:])
            break
        out.append(_ansi_c_body(text[i + 2 : j], cut))
        i = j + 1
    return "".join(out)


# main's reading of $'...' before #340 (#321), kept as it was: \xHH and
# octal escapes in a body of word characters, ".", "/" and "-", cut at a
# NUL. normalize_for_deny checks it with the others, so the gate is never
# laxer than that reading.
_ANSI_C_V1 = re.compile(r"\$'((?:[\w./-]|\\x[0-9a-fA-F]{1,2}+|\\[0-7]{1,3}+)*+)'")
_ANSI_C_V1_ESCAPE = re.compile(r"\\x([0-9a-fA-F]{1,2})|\\([0-7]{1,3})")


def _ansi_c_v1_char(m: re.Match) -> str:
    ch = chr(int(m.group(1), 16) if m.group(1) else int(m.group(2), 8))
    return ch if ch == "\0" or _ANSI_C_KEEP.fullmatch(ch) else "_"


def ansi_c_strings_v1(text: str) -> str:
    """main's $'...' reading before #340 (see _ANSI_C_V1)."""
    return _ANSI_C_V1.sub(lambda m: _ANSI_C_V1_ESCAPE.sub(_ansi_c_v1_char, m.group(1)).split("\0", 1)[0], text)


def ansi_c_spells_command(text: str) -> bool:
    r"""Whether a $'...' anywhere in the text (also inside quotes) has a
    \x, \u, \U or octal escape that decodes to an ASCII letter or digit, the
    stuff of a command name, as in $'\x73'udo. Such text asks (text_rules).
    Escapes for quotes, punctuation, whitespace and colours do not:
    $'It\x27s', cut -d $'\x3a', $'\n', $'\x1b[31m'. Linear: the quote of
    the next $' always ends the body before it, so each character is read
    once."""
    n = len(text)
    i = text.find("$'")
    while i >= 0:
        j = i + 2
        while j < n and text[j] != "'":
            if text[j] != "\\":
                j += 1
                continue
            if j + 1 < n and text[j + 1] in "xuU01234567":
                value, j = _ansi_c_escape(text, j)
                if isinstance(value, int) and value < 0x80 and chr(value).isalnum():
                    return True
            else:
                j += 2
        i = text.find("$'", max(j - 1, i + 2))
    return False


# text_rules asks before text with such an escape (ansi_c_spells_command).
ESCAPED_REASON = "types text spelled in escape codes"


# normalize_for_deny joins its readings with this: a line break ends each
# command and the ";" keeps \s in a rule from spanning two readings.
READINGS_SEP = "\n;\n"


def join_continuations(text: str) -> str:
    """The text as the shell reads it after a backslash before a line break:
    both gone, the lines joined with nothing between them (`su\\` Return `do`
    is `sudo`). Any character that types as Return counts, and so does CR LF."""
    return _CONTINUATION.sub("", re.sub(r"\\\r\n", "", text))


def normalize_for_deny(text: str) -> str:
    """Undo shell obfuscation for the deny check only; the typed text is unchanged."""
    out = re.sub(r"\$\{IFS\}|\$IFS", " ", text)
    # A backslash before a line break continues the command on the next line.
    # The shell joins the two with nothing between them; this keeps a space,
    # and text_rules also checks the text joined the shell's way
    # (join_continuations), so "su\" Return "do ls" reads as "sudo ls" while
    # "sudo \" Return "ls" still reads as sudo.
    out = re.sub(r"\\\r?\n", " ", out)
    # Quotes inside or around a bare word vanish in the shell: ba''sh,
    # b"a"sh, 'sh' and $'curl' run bash, sh and curl. $'...' is read as bash
    # reads it (ansi_c_strings): $'\x73h', $'\163h', $'sh' and $'\563h'
    # run sh, and a NUL drops the rest of that string. Each way of reading
    # it (following bash's quoting or not, with the NUL cut or not) is
    # checked: the result joins the distinct readings (READINGS_SEP), so
    # reading it another way can only add a deny.
    # main's reading before #340 (ansi_c_strings_v1) comes first and as it
    # was, so this is never laxer than main.
    readings = dict.fromkeys(
        [ansi_c_strings_v1(out)]
        + [
            ansi_c_strings(out, q, c, legacy)
            for q, c, legacy in (
                (True, True, False),
                (True, False, False),
                (True, True, True),
                (True, False, True),
                (False, True, False),
                (False, False, False),
            )
        ]
    )
    done = []
    for r in readings:
        r = re.sub(r"""(['"])([\w./-]*)\1""", r"\2", r)
        # The shell drops a backslash before a letter, digit, - . or /: s\udo
        # runs sudo and rm \-rf / runs rm -rf /. Not before _: sudo\_ is the
        # word sudo_, and keeping the backslash still reads it as sudo.
        done.append(re.sub(r"\\(?=[A-Za-z0-9./-])", "", r))
    return READINGS_SEP.join(dict.fromkeys(done))


def normalize_for_deny_v1(text: str) -> str:
    """normalize_for_deny as main had it before #340, with only main's
    $'...' reading: a test checks the gate never denies less than this."""
    out = re.sub(r"\\\r?\n", " ", re.sub(r"\$\{IFS\}|\$IFS", " ", text))
    out = re.sub(r"""(['"])([\w./-]*)\1""", r"\2", ansi_c_strings_v1(out))
    return re.sub(r"\\(?=[A-Za-z0-9])", "", out)


# Move to Trash, Empty Trash, delete immediately: deleting files.
