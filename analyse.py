"""Make the report's tables and plots from a raw.csv written by my_project.py.

Usage: python analyse.py results/run-1 "usual machine"

Writes, into the same directory as raw.csv:
    table_kem.md, table_signature.md, table_aead.md    (times in ms)
    plot_kem.png, plot_signature.png, plot_aead.png

Run 0 (the warm-up) is left out. The median comes from statistics.median, the
quartiles from statistics.quantiles with n=4, and the IQR is Q3 - Q1.
"""

import math
import os
import statistics
import sys

import matplotlib.pyplot as plt

KEM_ALGORITHMS = ["RSA-OAEP-3072", "RSA-OAEP-7680", "ECDH-P-256", "ECDH-P-384", "ECDH-P-521",
                  "X25519", "ML-KEM-768", "ML-KEM-1024"]
KEM_OPERATIONS = ["keygen", "encapsulate", "decapsulate"]

SIGNATURE_ALGORITHMS = ["RSA-PSS-3072", "RSA-PSS-7680", "ECDSA-P-256", "ECDSA-P-384", "ECDSA-P-521",
                        "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
SIGNATURE_OPERATIONS = ["keygen", "sign", "verify"]

AEAD_ALGORITHMS = ["AES-128-GCM", "AES-256-GCM", "ChaCha20-Poly1305", "AES-256-GCM-SIV"]
AEAD_OPERATIONS = ["encrypt", "decrypt"]
MESSAGE_LENGTHS = [64, 1024, 16384, 1048576]


def read_raw(path):
    """Return a dictionary from (part, algorithm, operation, message_bytes)
    to the list of times in nanoseconds, leaving out run 0."""
    times = {}
    with open(path) as file:
        file.readline()  # skip the header line
        for line in file:
            part, algorithm, operation, message_bytes, run, nanoseconds = line.strip().split(",")
            if run == "0":
                continue
            key = (part, algorithm, operation, int(message_bytes))
            times.setdefault(key, []).append(int(nanoseconds))
    return times


def median_and_iqr_ms(nanoseconds):
    quartiles = statistics.quantiles(nanoseconds, n=4)
    median = statistics.median(nanoseconds)
    iqr = quartiles[2] - quartiles[0]
    # 1 ms = 1,000,000 ns
    return median / 1000000, iqr / 1000000


def three_figures(value):
    """Format a time in ms to three significant figures, keeping trailing
    zeros so that, for example, 0.001 is shown as 0.00100 and 0.000001 as
    0.00000100."""
    if value == 0:
        return "0.00"
    value = float(f"{value:.3g}")  # round to three significant figures first
    # Number of decimal places that leaves three significant figures.
    decimals = 2 - math.floor(math.log10(abs(value)))
    if decimals > 0:
        return f"{value:.{decimals}f}"
    return f"{value:.0f}"


def write_table(path, header, rows):
    """Write a Markdown table, which can be pasted into a report."""
    with open(path, "w") as file:
        file.write("| " + " | ".join(header) + " |\n")
        file.write("|" + "---|" * len(header) + "\n")
        for row in rows:
            file.write("| " + " | ".join(row) + " |\n")


def table_and_bar_plot(times, part, title, algorithms, operations, directory, label):
    """The table and plot for Part 2 (key establishment) or Part 3 (signatures)."""
    header = ["Algorithm"]
    for operation in operations:
        header.append(operation + " median (ms)")
        header.append(operation + " IQR (ms)")

    rows = []
    medians = {}
    for operation in operations:
        medians[operation] = []

    for algorithm in algorithms:
        row = [algorithm]
        for operation in operations:
            median, iqr = median_and_iqr_ms(times[(part, algorithm, operation, 0)])
            row.append(three_figures(median))
            row.append(three_figures(iqr))
            medians[operation].append(median)
        rows.append(row)

    write_table(os.path.join(directory, "table_" + part + ".md"), header, rows)

    # One group of bars per algorithm, one bar per operation, log time axis.
    figure, axes = plt.subplots(figsize=(11, 5.5))
    width = 0.8 / len(operations)
    for i, operation in enumerate(operations):
        positions = [x + (i - (len(operations) - 1) / 2) * width for x in range(len(algorithms))]
        axes.bar(positions, medians[operation], width, label=operation)
    axes.set_yscale("log")
    axes.set_xticks(range(len(algorithms)))
    axes.set_xticklabels(algorithms, rotation=30, ha="right")
    axes.set_xlabel("Algorithm")
    axes.set_ylabel("Median time (ms)")
    axes.set_title(title + ": median time per operation (" + label + ")")
    axes.legend(title="Operation")
    axes.grid(axis="y", alpha=0.3)
    figure.tight_layout()
    figure.savefig(os.path.join(directory, "plot_" + part + ".png"), dpi=200)
    plt.close(figure)


def table_and_line_plot(times, directory, label):
    """The table and plot for Part 4 (authenticated encryption)."""
    header = ["Algorithm", "Message (B)"]
    for operation in AEAD_OPERATIONS:
        header.append(operation + " median (ms)")
        header.append(operation + " IQR (ms)")

    rows = []
    encrypt_medians = {}
    for algorithm in AEAD_ALGORITHMS:
        encrypt_medians[algorithm] = []
        for length in MESSAGE_LENGTHS:
            row = [algorithm, str(length)]
            for operation in AEAD_OPERATIONS:
                median, iqr = median_and_iqr_ms(times[("aead", algorithm, operation, length)])
                row.append(three_figures(median))
                row.append(three_figures(iqr))
                if operation == "encrypt":
                    encrypt_medians[algorithm].append(median)
            rows.append(row)

    write_table(os.path.join(directory, "table_aead.md"), header, rows)

    # Median encrypt time against message length, one line per algorithm,
    # both axes logarithmic.
    figure, axes = plt.subplots(figsize=(8, 5.5))
    markers = ["o", "s", "D", "^"]
    for algorithm, marker in zip(AEAD_ALGORITHMS, markers):
        axes.plot(MESSAGE_LENGTHS, encrypt_medians[algorithm], marker=marker, label=algorithm)
    axes.set_xscale("log")
    axes.set_yscale("log")
    axes.set_xticks(MESSAGE_LENGTHS)
    axes.set_xticklabels(["64", "1024", "16,384", "1,048,576"])
    axes.set_xlabel("Message length (B)")
    axes.set_ylabel("Median encrypt time (ms)")
    axes.set_title("Authenticated encryption: median encrypt time (" + label + ")")
    axes.legend(title="Algorithm")
    axes.grid(alpha=0.3)
    figure.tight_layout()
    figure.savefig(os.path.join(directory, "plot_aead.png"), dpi=200)
    plt.close(figure)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("Usage: python " + sys.argv[0] + " <results directory> <label>")
        print('For example: python ' + sys.argv[0] + ' results/run-1 "usual machine"')
        sys.exit(1)

    directory = sys.argv[1]
    label = sys.argv[2]
    times = read_raw(os.path.join(directory, "raw.csv"))

    table_and_bar_plot(times, "kem", "Key establishment", KEM_ALGORITHMS, KEM_OPERATIONS, directory, label)
    table_and_bar_plot(times, "signature", "Digital signatures", SIGNATURE_ALGORITHMS,
                       SIGNATURE_OPERATIONS, directory, label)
    table_and_line_plot(times, directory, label)

    print("Wrote the tables and plots to " + directory)
