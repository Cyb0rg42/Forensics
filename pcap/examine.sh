#!/bin/bash
#
# Script:  examine.sh
# Version: 1.0.0
# Author:  Karl Lovink
# Email:   karl@lovink.net
# Copyright (C) 2026 Karl Lovink
#
# License: GNU General Public License v3.0 or later (GPL-3.0-or-later)
#          This program is free software: you may redistribute it and/or
#          modify it under the terms of the GNU General Public License, as
#          published by the Free Software Foundation, either version 3 of
#          the License, or (at your option) any later version. You should
#          have received a copy of the License along with this program (see
#          COPYING); if not, see <https://www.gnu.org/licenses/gpl-3.0.html>
#
# Abstract:
#   Dialog-driven launcher for the forensics toolbox. Interactive front-end
#   that lets an analyst pick a tool from the forensics pipeline (zeek,
#   extract2dir, copy2original) or one of the miscellaneous tools
#   (smbtimeline, carvesmb, pcapdetails) via dialog menus. All tool
#   arguments are gathered through native dialog widgets (file/dir browsers,
#   listboxes, checklists, inputbox) so no flags need to be remembered.
#   Long-running commands stream live output into a progress box and tee
#   stdout/stderr into <repo>/logs/.
#
#   Each menu entry corresponds to a Python tool in this repository (or a
#   Zeek run). All command-line arguments are gathered through dialog
#   widgets:
#     * file/directory paths   -> --fselect / --dselect file browser
#     * fixed value sets       -> --menu / --radiolist listbox
#     * boolean flags          -> --checklist (toggle on/off)
#     * free text / numbers    -> --inputbox
#
#   A `--debug` toggle is offered (enabled or disabled) for every tool that
#   supports it.
#
#   Requirements: the `dialog` utility must be installed (apt: dialog).
#
# Usage:
#   ./examine.sh
#
# History:
#   1.0.0  karl@lovink.net  Initial version
#

set -u

DIALOG=${DIALOG:-dialog}
TIMESTAMP=$(date +%Y%m%d%H%M%S)
BACKTITLE="Network Analyse"

# Resolve the directory this script lives in, following symlinks, so the
# Python tools next to it are found regardless of the caller's $PWD.
_resolve_script_dir() {
    local src="${BASH_SOURCE[0]}" dir
    while [ -L "$src" ]; do
        dir=$(cd -P "$(dirname "$src")" && pwd)
        src=$(readlink "$src")
        [[ "$src" != /* ]] && src="$dir/$src"
    done
    cd -P "$(dirname "$src")" && pwd
}
SCRIPT_DIR=$(_resolve_script_dir)
HEIGHT=20
WIDTH=78
MENU_HEIGHT=12

if ! command -v "$DIALOG" >/dev/null 2>&1; then
    echo "The '$DIALOG' utility is required. Install it (e.g. apt install dialog)." >&2
    exit 2
 fi

cleanup() { clear; }
trap cleanup EXIT

# ---------------------------------------------------------------------------
# Generic dialog helpers. They write the user's answer to stdout (fd 1) by
# routing dialog's own output through fd 3 (dialog writes results to stderr).
# A non-zero exit from dialog (Cancel/Esc) is propagated so callers can abort.
# ---------------------------------------------------------------------------

dlg_input() {
    # dlg_input <title> <prompt> [default]
    local title="$1" prompt="$2" default="${3:-}"
    $DIALOG --backtitle "$BACKTITLE" --title "$title" \
        --inputbox "$prompt" 10 "$WIDTH" "$default" 3>&1 1>&2 2>&3
}

dlg_file() {
    # dlg_file <title> [start-path]
    local title="$1" start="${2:-$PWD/}"
    [ -d "$start" ] && start="${start%/}/"
    $DIALOG --backtitle "$BACKTITLE" --title "$title" \
        --fselect "$start" 16 "$WIDTH" 3>&1 1>&2 2>&3
}

dlg_dir() {
    # dlg_dir <title> [start-path]
    local title="$1" start="${2:-$PWD/}"
    [ -d "$start" ] && start="${start%/}/"
    $DIALOG --backtitle "$BACKTITLE" --title "$title" \
        --dselect "$start" 16 "$WIDTH" 3>&1 1>&2 2>&3
}

dlg_menu() {
    # dlg_menu <title> <prompt> tag1 desc1 [tag2 desc2 ...]
    local title="$1" prompt="$2"; shift 2
    $DIALOG --backtitle "$BACKTITLE" --title "$title" \
        --menu "$prompt" "$HEIGHT" "$WIDTH" "$MENU_HEIGHT" "$@" 3>&1 1>&2 2>&3
}

dlg_radiolist() {
    # dlg_radiolist <title> <prompt> tag1 desc1 onoff1 ...
    local title="$1" prompt="$2"; shift 2
    $DIALOG --backtitle "$BACKTITLE" --title "$title" \
        --radiolist "$prompt" "$HEIGHT" "$WIDTH" "$MENU_HEIGHT" "$@" 3>&1 1>&2 2>&3
}

dlg_checklist() {
    # dlg_checklist <title> <prompt> tag1 desc1 onoff1 ...
    # Returns space-separated list of selected tags on stdout.
    local title="$1" prompt="$2"; shift 2
    $DIALOG --backtitle "$BACKTITLE" --title "$title" \
        --separate-output --checklist "$prompt" \
        "$HEIGHT" "$WIDTH" "$MENU_HEIGHT" "$@" 3>&1 1>&2 2>&3
}

dlg_yesno() {
    # dlg_yesno <title> <prompt>  -> exit 0 = yes, 1 = no
    local title="$1" prompt="$2"
    $DIALOG --backtitle "$BACKTITLE" --title "$title" \
        --yesno "$prompt" 8 "$WIDTH"
}

dlg_msg() {
    local title="$1" msg="$2"
    $DIALOG --backtitle "$BACKTITLE" --title "$title" --msgbox "$msg" 10 "$WIDTH"
}

# Ask Yes/No for the --debug flag. Returns 0 if enabled.
ask_debug() {
    dlg_yesno "--debug" "Enable --debug output for this run?"
}

# Show the assembled command, ask for confirmation, run it, stream live output
# into a dialog --progressbox so long-running commands keep showing progress,
# and tee stdout/stderr into per-run log files under <script-dir>/logs/.
#
# Log filenames: <label-without-.py>.<YYYYMMDDHHMMSS>.stdout
#                <label-without-.py>.<YYYYMMDDHHMMSS>.stderr
run_command() {
    local label="$1"; shift
    local pretty
    pretty=$(printf '%q ' "$@")
    $DIALOG --backtitle "$BACKTITLE" --title "Confirm: $label" \
        --yesno "About to execute:\n\n$pretty\n\nProceed?" 14 "$WIDTH" || return 1

    # Logs go to <parent-of-script-dir>/logs/, e.g. if examine.sh lives in
    # /foo/tools/ the logs end up in /foo/logs/. Use plain dirname so this
    # works even if a path component is a symlink (cd -P "$dir/.." would
    # resolve through the symlink target).
    local logs parent
    parent=$(dirname "$SCRIPT_DIR")
    logs="$parent/logs"
    mkdir -p "$logs" || { dlg_msg "$label" "Cannot create log dir:\n$logs"; return 1; }
    local ts stem out err rcfile rc
    ts=$(date +%Y%m%d%H%M%S)
    stem="${label%.py}"
    out="$logs/${stem}.${ts}.stdout"
    err="$logs/${stem}.${ts}.stderr"
    rcfile=$(mktemp) || return 1

    clear
    # Inner subshell runs the command, tees stdout/stderr to log files, and
    # records the exit status in $rcfile. The outer subshell merges both
    # streams and pipes them into --progressbox for a live view.
    (
        ( "$@"; echo $? >"$rcfile" ) \
            > >(tee "$out") \
            2> >(tee "$err" >&2)
    ) 2>&1 | $DIALOG --backtitle "$BACKTITLE" \
        --title "$label - running (live output)" \
        --progressbox "Command: $pretty\nstdout: $out\nstderr: $err" \
        24 "$WIDTH"

    rc=$(cat "$rcfile" 2>/dev/null)
    rm -f "$rcfile"
    [ -z "$rc" ] && rc=1
    dlg_msg "$label" "Exit code: $rc\n\nstdout: $out\nstderr: $err"
    return "$rc"
}

# Repeatedly prompt for files (used for nargs="+" arguments).
collect_files() {
    # collect_files <title> [start]  -> echoes one path per line
    local title="$1" start="${2:-$PWD/}" path
    while :; do
        path=$(dlg_file "$title" "$start") || return 1
        [ -n "$path" ] && printf '%s\n' "$path"
        dlg_yesno "$title" "Add another file?" || break
    done
}

# ---------------------------------------------------------------------------
# Per-tool runners.
# ---------------------------------------------------------------------------

run_zeek() {
    local pcap pcap_dir pcap_base
    pcap=$(dlg_file "zeek - input PCAP" "./pcap/merged.pcap") || return 1
    [ -z "$pcap" ] && { dlg_msg "zeek" "No PCAP selected."; return 1; }
    if [ ! -f "$pcap" ]; then
        dlg_msg "zeek" "Selected PCAP does not exist:\n$pcap"
        return 1
    fi
    pcap_dir=$(cd -P "$(dirname "$pcap")" && pwd) || {
        dlg_msg "zeek" "Cannot access directory of:\n$pcap"; return 1; }
    pcap_base=$(basename "$pcap")

    # Run inside the pcap's directory via a tiny wrapper so logging + progress
    # display in run_command apply uniformly.
    run_command "zeek" /usr/bin/env bash -c \
        'cd "$1" && exec /opt/zeek/bin/zeek -C --time -r "$2" frameworks/files/extract-all-files' \
        zeek-runner "$pcap_dir" "$pcap_base"
}

run_smbtimeline() {
    local pcap output fmt flags debug=0 ports_only=0
    pcap=$(dlg_file "smbtimeline - --pcap (required)" "./pcap/merged.pcap") || return 1
    [ -z "$pcap" ] && return 1

    if dlg_yesno "smbtimeline - --output" "Write output to a file? (No = stdout)"; then
        output=$(dlg_file "smbtimeline - --output path" "./smbtimeline-$(date +%Y%m%d%H%M%S).json") || return 1
    else
        output=""
    fi

    fmt=$(dlg_radiolist "smbtimeline - --format" "Choose the output format:" \
        csv  "Comma-separated values (default)" off \
        text "Human-readable text"              off \
        json "JSON Lines"                       on) || return 1

    flags=$(dlg_checklist "smbtimeline - flags" "Toggle optional flags:" \
        debug      "--debug (diagnostic counters to stderr)" on \
        ports-only "--ports-only (fast counting pass)"      off) || return 1

    local cmd=("$SCRIPT_DIR/smbtimeline.py" --pcap "$pcap" --format "$fmt")
    [ -n "$output" ] && cmd+=(--output "$output")
    while IFS= read -r f; do
        [ -z "$f" ] && continue
        cmd+=(--"$f")
    done <<<"$flags"

    run_command "smbtimeline" "${cmd[@]}"
}

run_extract2dir() {
    local extracted completedir files_log smb_files_log conn_log protocol debug
    extracted=$(dlg_dir "extract2dir - --extracted (required)" "./pcap/merged.pcap") || return 1
    if [ ! -d "$extracted" ]; then
        dlg_msg "extract2dir - error" "--extracted directory does not exist:\n$extracted"
        return 1
    fi
    completedir=$(dlg_dir "extract2dir - --completedir (required)" "./complete") || return 1
    if [ -z "$completedir" ]; then
        dlg_msg "extract2dir - error" "--completedir is required."
        return 1
    fi
    files_log=$(dlg_file "extract2dir - --files-log" "./pcap/files.log") || return 1
    if [ ! -f "$files_log" ]; then
        dlg_msg "extract2dir - error" "--files-log does not exist:\n$files_log"
        return 1
    fi
    smb_files_log=$(dlg_file "extract2dir - --smb-files-log" "./pcap/smb_files.log") || return 1
    if [ ! -f "$smb_files_log" ]; then
        dlg_msg "extract2dir - error" "--smb-files-log does not exist:\n$smb_files_log"
        return 1
    fi
    conn_log=$(dlg_file "extract2dir - --conn-log" "./pcap/conn.log") || return 1
    if [ ! -f "$conn_log" ]; then
        dlg_msg "extract2dir - error" "--conn-log does not exist:\n$conn_log"
        return 1
    fi

    protocol=$(dlg_radiolist "extract2dir - --protocol" "Restrict processing to:" \
        SMB  "SMB only"              off \
        HTTP "HTTP only"             off \
        SSL  "SSL only"              off \
        ALL  "SMB + HTTP + SSL"      on) || return 1

    if ask_debug; then debug=1; else debug=0; fi

    local cmd=("$SCRIPT_DIR/extract2dir.py"
        --extracted "$extracted"
        --completedir "$completedir"
        --files-log "$files_log"
        --smb-files-log "$smb_files_log"
        --conn-log "$conn_log"
        --protocol "$protocol")
    [ "$debug" -eq 1 ] && cmd+=(--debug)

    run_command "extract2dir" "${cmd[@]}"
}

run_copy2original() {
    local input output flags
    input=$(dlg_dir "copy2original - --input (required)" "./complete") || return 1
    output=$(dlg_dir "copy2original - --output (required)" "./cleaned") || return 1
    flags=$(dlg_checklist "copy2original - flags" "Toggle optional flags:" \
        dry-run   "--dry-run (do not write anything)" off \
        overwrite "--overwrite existing destinations"  off \
        debug     "--debug (per-file scanning events)" on) || return 1

    local cmd=("$SCRIPT_DIR/copy2original.py" --input "$input" --output "$output")
    while IFS= read -r f; do
        [ -z "$f" ] && continue
        cmd+=(--"$f")
    done <<<"$flags"
    run_command "copy2original" "${cmd[@]}"
}

run_carvesmb() {
    local outputdir zeek_bin pcaps smb_logs flags
    mapfile -t pcaps < <(collect_files "carvesmb - --pcap (one or more)" "./") || return 1
    [ "${#pcaps[@]}" -eq 0 ] && { dlg_msg "carvesmb" "At least one --pcap is required."; return 1; }

    outputdir=$(dlg_dir "carvesmb - --outputdir (required)" "./carved/") || return 1

    if dlg_yesno "carvesmb - --smb-log" "Provide one or more Zeek smb_files.log paths?"; then
        mapfile -t smb_logs < <(collect_files "carvesmb - --smb-log" "./")
    else
        smb_logs=()
    fi

    flags=$(dlg_checklist "carvesmb - flags" "Toggle optional flags:" \
        debug                "--debug (per-file discovery log)"             on  \
        collapse-paths       "--collapse-paths (legacy single-file output)" off \
        emit-create-markers  "--emit-create-markers under _events/"          off \
        touch-empty-files    "--touch-empty-files on OPEN/CREATE"            off \
        no-zeek-meta         "--no-zeek-meta (skip .zeek-meta.json notes)"   off \
        omit-lsarpc          "--omit-lsarpc (skip lsarpc named pipe)"        off \
        omit-samr            "--omit-samr (skip samr named pipe)"            off \
        no-organize-versions "--no-organize-versions (skip versions/ pass)"  off \
        auto-smb-log         "--auto-smb-log (run Zeek if log missing)"      off) || return 1

    zeek_bin=$(dlg_input "carvesmb - --zeek-bin" "Path to the zeek binary:" "/opt/zeek/bin/zeek") || return 1

    local cmd=("$SCRIPT_DIR/carvesmb.py" --pcap "${pcaps[@]}" --outputdir "$outputdir")
    if [ "${#smb_logs[@]}" -gt 0 ]; then
        cmd+=(--smb-log "${smb_logs[@]}")
    fi
    while IFS= read -r f; do
        [ -z "$f" ] && continue
        cmd+=(--"$f")
    done <<<"$flags"
    [ -n "$zeek_bin" ] && [ "$zeek_bin" != "/opt/zeek/bin/zeek" ] && cmd+=(--zeek-bin "$zeek_bin")

    run_command "carvesmb" "${cmd[@]}"
}

run_pcapdetails() {
    local files=() path has_pcap=0
    while :; do
        path=$(dlg_file "pcapdetails - select a .pcap/.pcapng file" "./") || break
        if [ -z "$path" ]; then
            dlg_msg "pcapdetails" "No file selected. Please choose a .pcap or .pcapng file."
            continue
        fi
        if [ ! -e "$path" ]; then
            dlg_msg "pcapdetails" "Path does not exist:\n$path"
            continue
        fi
        case "${path,,}" in
            *.pcap|*.pcapng|*.pcap.gz|*.pcapng.gz)
                files+=("$path"); has_pcap=1 ;;
            *)
                dlg_msg "pcapdetails" \
                    "Selected file is not a pcap/pcapng:\n$path\n\nPlease select a .pcap or .pcapng file."
                continue ;;
        esac
        dlg_yesno "pcapdetails" "Add another pcap file?" || break
    done

    if [ "$has_pcap" -eq 0 ]; then
        dlg_msg "pcapdetails - error" \
            "pcapdetails can only run when at least one pcap file is selected.\nAborting."
        return 1
    fi

    run_command "pcapdetails" "$SCRIPT_DIR/pcapdetails.py" "${files[@]}"
}

# ---------------------------------------------------------------------------
# Main menu loop. The previously supported `examine.sh <name>` CLI form is
# preserved for backwards compatibility.
# ---------------------------------------------------------------------------

dispatch() {
    case "$1" in
        zeek)          run_zeek ;;
        smbtimeline)   run_smbtimeline ;;
        extract2dir)   run_extract2dir ;;
        copy2original) run_copy2original ;;
        carvesmb)      run_carvesmb ;;
        pcapdetails)   run_pcapdetails ;;
        *) echo "Unknown argument: $1" >&2; return 1 ;;
    esac
}

if [ $# -gt 0 ]; then
    dispatch "$1"
    exit $?
fi

while :; do
    choice=$(dlg_menu "$BACKTITLE" "Choose a tool to run (Cancel to quit):" \
        "____________" "----------------- Analyse pipeline ----------------" \
        zeek          "Step 1 - Run Zeek to extract files from a PCAP" \
        extract2dir   "Step 2 - Rebuild SMB tree from Zeek extracted files" \
        copy2original "Step 3 - Reconstruct the original filetree" \
        "____________" "----------------- Miscellaneous tools -------------" \
        smbtimeline   "Build an SMB-only timeline from a PCAP" \
        pcapdetails   "Summarize pcap/pcapng files" \
        "____________" "----------------- Experimental tools --------------" \
        carvesmb      "Carve SMB payloads directly from PCAP(s) no Zeek" ) || break
    [ -z "$choice" ] && break
    case "$choice" in
        ___*) continue ;;  # section headers, not actions
    esac
    dispatch "$choice"
    rc=$?
    echo
    if [ $rc -eq 0 ]; then
        read -r -p "Done. Press Enter to return to the menu..." _
    else
        read -r -p "Command exited with status $rc. Press Enter to continue..." _
    fi
done

