from ori_export.formats.csv_json import read_csv, read_jsonl
rows = read_csv(open("ori-search-....csv", "rb").read())   # ignora comentários '#'
records = read_jsonl(open("ori-alerts-....jsonl", "rb").read())