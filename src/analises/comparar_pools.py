import pandas as pd, json
for det in ["if", "svm"]:
    csv = pd.read_csv(f"piloto_final_300_{det}_flow_ids.csv")      # ids do pool congelado de 300 alertas
    with open(f"prompts_final_300_{det}.json", encoding="utf-8") as f:
        ids = [p["flow_id_interno"] for p in json.load(f)]
    print(det.upper(), "mesma ordem:", list(csv.flow_id_interno) == ids,
          "| mesmo conjunto:", set(csv.flow_id_interno) == set(ids))