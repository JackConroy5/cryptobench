"""Print the details that Part 1 of the report asks for. Run it once on your
usual machine and once in the second environment.

Usage: python system_info.py results/run-1

Also saves the output as system_info.txt in the directory given. If a line says
"unknown", look the value up in your system settings instead.
"""

import os
import platform
import subprocess
import sys

import cryptography
from cryptography.hazmat.backends.openssl.backend import backend


def run_command(command):
    """Run a command and return what it prints, or "" if it fails."""
    try:
        return subprocess.run(command, capture_output=True, text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def cpu_model():
    if platform.system() == "Linux":
        with open("/proc/cpuinfo") as file:
            for line in file:
                # "model name" on most PCs; "Model" on a Raspberry Pi.
                if line.startswith("model name") or line.startswith("Model"):
                    return line.split(":", 1)[1].strip()
    if platform.system() == "Darwin":
        return run_command(["sysctl", "-n", "machdep.cpu.brand_string"])
    if platform.system() == "Windows":
        return run_command(["powershell", "-Command", "(Get-CimInstance Win32_Processor).Name"])
    return "unknown"


def memory():
    if platform.system() == "Linux":
        with open("/proc/meminfo") as file:
            kilobytes = int(file.readline().split()[1])  # first line is MemTotal
        return f"{kilobytes / 1024 / 1024:.1f} GiB"
    if platform.system() == "Darwin":
        return f"{int(run_command(['sysctl', '-n', 'hw.memsize'])) / 1024 ** 3:.1f} GiB"
    if platform.system() == "Windows":
        size = run_command(["powershell", "-Command", "(Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory"])
        return f"{int(size) / 1024 ** 3:.1f} GiB"
    return "unknown"


if __name__ == "__main__":
    lines = [
        "CPU model: " + (cpu_model() or "unknown"),
        "Architecture: " + platform.machine(),
        "Cores (logical CPUs): " + str(os.cpu_count()),
        "Memory: " + memory(),
        "Operating system: " + platform.platform(),
        "Python: " + platform.python_version(),
        "pyca/cryptography: " + cryptography.__version__,
        "OpenSSL: " + backend.openssl_version_text(),
    ]
    for line in lines:
        print(line)

    if len(sys.argv) == 2:
        os.makedirs(sys.argv[1], exist_ok=True)
        with open(os.path.join(sys.argv[1], "system_info.txt"), "w") as file:
            for line in lines:
                file.write(line + "\n")
