# CryptoBench

Times key establishment, digital signatures, and authenticated encryption in
pyca/cryptography (version 50 or later).

## Setup (in both environments, with the same versions)

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install --upgrade pip
pip install -r requirements.txt
```

## Run

```bash
# Usual machine
python system_info.py results/run-1
python my_project.py results/run-1
python analyse.py results/run-1 "usual machine"

# Second environment (same script, unchanged)
python system_info.py results/run-2
python my_project.py results/run-2
python analyse.py results/run-2 "second environment"
```

- `my_project.py` uses only pyca/cryptography and the standard library. It
  writes `raw.csv`, which has one row for every timed run, warm-ups included.
- `analyse.py` reads `raw.csv` and writes the tables (`table_*.md`, times in ms)
  and the plots (`plot_*.png`) for Parts 2 to 5.
- `system_info.py` prints the Part 1 details and saves them as `system_info.txt`.

