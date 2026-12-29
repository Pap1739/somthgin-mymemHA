"""List running AI-agent and MCP-related processes on Windows."""

import ctypes
import json
import os
import re
import subprocess
import sys
from ctypes import wintypes


AGENT_MARKERS = (
    "copilot",
    "claude",
    "codex",
    "cursor",
    "windsurf",
    "gemini",
    "aider",
    "continue",
    "goose",
    "openhands",
    "opencode",
    "cline",
    "roo-cline",
)
AGENT_MARKER = re.compile(
    r"(?<![a-z0-9])(?:{})(?![a-z0-9])".format(
        "|".join(re.escape(marker) for marker in AGENT_MARKERS)
    ),
    re.IGNORECASE,
)
MCP_MARKER = re.compile(
    r"\bmcp\b|modelcontextprotocol|mcp[-_ ]server|@[a-z0-9._-]+/mcp(?:[-/]|$)",
    re.IGNORECASE,
)
SECRET_ARGUMENT = re.compile(
    r"""(?ix)
    (--?(?:api[-_]?key|token|password|secret|authorization)(?:=|\s+))
    (?:"[^"]*"|'[^']*'|[^\s]+)
    """
)
SECRET_ASSIGNMENT = re.compile(
    r"""(?ix)
    (\b(?:api[-_]?key|access[-_]?token|password|secret|authorization)
    \s*=\s*)(?:"[^"]*"|'[^']*'|[^\s]+)
    """
)
AGENT_ENV_NAME = re.compile(r"AGENT", re.IGNORECASE)
AGENT_ENV_VARIABLE = r"(?:AGENT[A-Z0-9_]*|[A-Z_][A-Z0-9_]*AGENT[A-Z0-9_]*)"
AGENT_ENV_REFERENCE = re.compile(
    r"(?i)%({0})%|\$env:({0})|\$\{{({0})\}}|\$({0})".format(
        AGENT_ENV_VARIABLE
    )
)
AGENT_ENV_ASSIGNMENT = re.compile(
    r"(?i)(?<![-\w])({})\s*=".format(AGENT_ENV_VARIABLE)
)
SENSITIVE_ENV_NAME = re.compile(
    r"TOKEN|KEY|PASSWORD|SECRET|AUTH|(?:^|_)ID(?:_|$)",
    re.IGNORECASE,
)


class PROCESS_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("ExitStatus", ctypes.c_long),
        ("PebBaseAddress", ctypes.c_void_p),
        ("AffinityMask", ctypes.c_void_p),
        ("BasePriority", ctypes.c_long),
        ("UniqueProcessId", ctypes.c_void_p),
        ("InheritedFromUniqueProcessId", ctypes.c_void_p),
    ]


def get_processes():
    """Return process details from Windows Management Instrumentation."""
    if os.name != "nt":
        raise RuntimeError("This script currently supports Windows only.")

    command = (
        "Get-CimInstance Win32_Process | "
        "Select-Object ProcessId, Name, ExecutablePath, CommandLine | "
        "ConvertTo-Json -Compress"
    )
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True,
        text=True,
        check=True,
    )
    output = result.stdout.strip()
    if not output:
        return []

    processes = json.loads(output)
    return processes if isinstance(processes, list) else [processes]


def parse_agent_environment(raw_environment):
    """Return name/value pairs for environment variables whose names include AGENT."""
    decoded = raw_environment.decode("utf-16-le", errors="replace")
    entries = decoded.split("\0\0", 1)[0].split("\0")
    matches = []
    for entry in entries:
        if entry.startswith("="):
            name, separator, value = entry[1:].partition("=")
            name = "=" + name
        else:
            name, separator, value = entry.partition("=")
        if separator and is_agent_environment_name(name):
            matches.append((name, value))
    return matches


def is_agent_environment_name(name):
    return bool(AGENT_ENV_NAME.search(name)) and not name.upper().endswith("_USER_AGENT")


def _process_pointer_size(process_handle):
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    is_wow64_process2 = getattr(kernel32, "IsWow64Process2", None)
    if is_wow64_process2 is not None:
        process_machine = wintypes.USHORT()
        native_machine = wintypes.USHORT()
        is_wow64_process2.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.USHORT),
            ctypes.POINTER(wintypes.USHORT),
        ]
        is_wow64_process2.restype = wintypes.BOOL
        if not is_wow64_process2(
            process_handle,
            ctypes.byref(process_machine),
            ctypes.byref(native_machine),
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        machine = process_machine.value or native_machine.value
        return 8 if machine in (0x8664, 0xAA64, 0xA641) else 4

    is_wow64 = kernel32.IsWow64Process
    is_wow64.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
    is_wow64.restype = wintypes.BOOL
    target_is_wow64 = wintypes.BOOL()
    if not is_wow64(process_handle, ctypes.byref(target_is_wow64)):
        raise ctypes.WinError(ctypes.get_last_error())
    if target_is_wow64.value:
        return 4

    current_is_wow64 = wintypes.BOOL()
    if not is_wow64(kernel32.GetCurrentProcess(), ctypes.byref(current_is_wow64)):
        raise ctypes.WinError(ctypes.get_last_error())
    if current_is_wow64.value:
        return 8
    return ctypes.sizeof(ctypes.c_void_p)


def _read_process_memory(kernel32, process_handle, address, size):
    buffer = (ctypes.c_ubyte * size)()
    bytes_read = ctypes.c_size_t()
    if not kernel32.ReadProcessMemory(
        process_handle,
        ctypes.c_void_p(address),
        buffer,
        size,
        ctypes.byref(bytes_read),
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    if bytes_read.value != size:
        raise OSError("ReadProcessMemory returned an incomplete result")
    return bytes(buffer)


def read_agent_environment(pid):
    """Read AGENT-named variables from a process environment block."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.ReadProcessMemory.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    kernel32.ReadProcessMemory.restype = wintypes.BOOL

    access = 0x0400 | 0x0010  # PROCESS_QUERY_INFORMATION | PROCESS_VM_READ
    process_handle = kernel32.OpenProcess(access, False, pid)
    if not process_handle:
        raise ctypes.WinError(ctypes.get_last_error())

    try:
        pointer_size = _process_pointer_size(process_handle)
        if pointer_size > ctypes.sizeof(ctypes.c_void_p):
            raise OSError("64-bit process memory requires 64-bit Python")

        basic_info = PROCESS_BASIC_INFORMATION()
        return_length = wintypes.ULONG()
        ntdll = ctypes.WinDLL("ntdll")
        query_process = ntdll.NtQueryInformationProcess
        query_process.argtypes = [
            wintypes.HANDLE,
            wintypes.ULONG,
            ctypes.c_void_p,
            wintypes.ULONG,
            ctypes.POINTER(wintypes.ULONG),
        ]
        query_process.restype = ctypes.c_long
        status = query_process(
            process_handle,
            0,
            ctypes.byref(basic_info),
            ctypes.sizeof(basic_info),
            ctypes.byref(return_length),
        )
        if status != 0:
            raise OSError("NtQueryInformationProcess failed with NTSTATUS 0x{:08X}".format(status & 0xFFFFFFFF))

        peb_address = basic_info.PebBaseAddress
        if pointer_size == 4:
            wow64_peb = ctypes.c_size_t()
            wow64_status = query_process(
                process_handle,
                26,
                ctypes.byref(wow64_peb),
                ctypes.sizeof(wow64_peb),
                ctypes.byref(return_length),
            )
            if wow64_status == 0 and wow64_peb.value:
                peb_address = wow64_peb.value
        parameters_offset = 0x20 if pointer_size == 8 else 0x10
        environment_offset = 0x80 if pointer_size == 8 else 0x48
        parameters_data = _read_process_memory(
            kernel32, process_handle, peb_address + parameters_offset, pointer_size
        )
        parameters_address = int.from_bytes(parameters_data, "little")
        environment_data = _read_process_memory(
            kernel32,
            process_handle,
            parameters_address + environment_offset,
            pointer_size,
        )
        environment_address = int.from_bytes(environment_data, "little")
        if not environment_address:
            return []

        raw_environment = bytearray()
        while len(raw_environment) < 131072:
            address = environment_address + len(raw_environment)
            page_remaining = 4096 - (address % 4096)
            chunk_size = min(page_remaining - (page_remaining % 2), 4096)
            chunk = _read_process_memory(kernel32, process_handle, address, chunk_size)
            raw_environment.extend(chunk)
            terminator = next(
                (
                    offset
                    for offset in range(0, len(raw_environment) - 3, 2)
                    if raw_environment[offset : offset + 4] == b"\0\0\0\0"
                ),
                None,
            )
            if terminator is not None:
                return parse_agent_environment(raw_environment[: terminator + 2])
        raise OSError("Process environment exceeded the scan limit")
    finally:
        kernel32.CloseHandle(process_handle)


def redact_command(command):
    command = SECRET_ARGUMENT.sub(r"\1[REDACTED]", command)
    return SECRET_ASSIGNMENT.sub(r"\1[REDACTED]", command)


def find_command_agent_references(command):
    names = {
        next(group for group in match.groups() if group)
        for match in AGENT_ENV_REFERENCE.finditer(command)
    }
    names.update(AGENT_ENV_ASSIGNMENT.findall(command))
    return sorted(
        (name for name in names if is_agent_environment_name(name)),
        key=str.casefold,
    )


def find_ai_processes(processes, agent_environments):
    matches = []
    for process in processes:
        command = process.get("CommandLine") or ""
        name = process.get("Name") or "unknown"
        pid = int(process.get("ProcessId") or 0)
        searchable = (name + " " + command).casefold()
        if (
            name.casefold() in ("powershell.exe", "pwsh.exe")
            and "get-ciminstance win32_process" in searchable
        ):
            continue
        is_agent = AGENT_MARKER.search(searchable) is not None
        is_mcp = MCP_MARKER.search(searchable) is not None
        environment = agent_environments.get(pid, [])
        command_references = find_command_agent_references(command)
        categories = []
        if is_agent:
            categories.append("AI agent")
        if is_mcp:
            categories.append("MCP server")
        if environment:
            categories.append("AGENT env")
        if command_references:
            categories.append("AGENT env ref")
        if categories:
            agent_variables = "; ".join(
                "{}={}".format(
                    variable,
                    "[REDACTED]"
                    if SENSITIVE_ENV_NAME.search(variable)
                    else redact_command(value)[:160],
                )
                for variable, value in environment
            )
            matches.append(
                (
                    pid,
                    name,
                    " + ".join(categories),
                    redact_command(command) or process.get("ExecutablePath") or "",
                    agent_variables,
                    ", ".join(command_references),
                )
            )
    return sorted(matches)


def main():
    try:
        processes = get_processes()
        agent_environments = {}
        unreadable = 0
        for process in processes:
            pid = int(process.get("ProcessId") or 0)
            if not pid:
                continue
            try:
                variables = read_agent_environment(pid)
            except (OSError, ValueError, ctypes.ArgumentError, OverflowError):
                unreadable += 1
                continue
            if variables:
                agent_environments[pid] = variables
        matches = find_ai_processes(processes, agent_environments)
    except (OSError, subprocess.CalledProcessError, json.JSONDecodeError, RuntimeError) as error:
        print("Could not inspect running processes: {}".format(error), file=sys.stderr)
        return 1

    if not matches:
        print("No matching AI-agent, MCP, or AGENT environment references found.")
    else:
        print("{:<8} {:<28} {:<37} {}".format(
            "PID", "PROCESS", "TYPE", "COMMAND / ENV DETAILS"
        ))
        for pid, name, process_type, command, variables, references in matches:
            details = command
            if variables:
                details += " | env: " + variables
            if references:
                details += " | env refs: " + references
            print("{:<8} {:<28} {:<37} {}".format(
                pid, name[:28], process_type, details
            ))
    if unreadable:
        print(
            "Note: could not inspect environment variables for {} process(es) "
            "(permissions, process exit, or Python/process bitness).".format(unreadable),
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())