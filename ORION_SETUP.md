# ORION 2026 local dataset setup (Windows)

The ORION importer is a small Python helper used by the existing Node/TypeScript application. It streams the five `.csv.zst` files and creates bounded CSV samples under `data/orion-2026-sample/`.

## 1. Install the Python dependency

Run from the project root (the folder containing `package.json`):

```powershell
python -m pip install -r requirements-orion.txt
```

The requirements file intentionally contains only `zstandard`. CSV parsing and sampling use Python's standard library; the existing model pipeline is implemented in the TypeScript application.

## 2. Install and start the app

```powershell
npm install
npm run dev
```

## 3. Import the local dataset

Open Dataset Management and use the local ORION import control. The default directory is:

```text
E:/oniondataset
```

The importer searches recursively for `day1.csv.zst` through `day5.csv.zst`. It scans each compressed file sequentially and samples up to 2,000 rows per binary class per day by default. It does not extract the 2.8 GB archive or load it all into RAM.

The application then uses the existing dataset and training routes. Check the import summary before starting training.
