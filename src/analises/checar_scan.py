import json, glob, os, re
for det, pasta in (("if", "estagio4_final_IF"), ("svm", "estagio4_final_SVM")):
    res = json.load(open(glob.glob(os.path.join(pasta, "resultados_*.json"))[0], encoding="utf-8"))
    prm = {p["flow_id_interno"]: p for p in json.load(open(f"prompts_final_300_{det}.json", encoding="utf-8"))}
    scan = []
    for r in res:
        if r["categoria_esperada_gabarito"] != "CAT-SCAN":
            continue
        dur = float(re.search(r"~([\d.]+) segundos", prm[r["flow_id_interno"]]["texto_serializado"]).group(1))
        scan.append((dur, r["categoria_prevista_llm"]))
    curtos = [x for x in scan if x[0] < 0.05]
    longos = [x for x in scan if x[0] >= 0.05]
    acertos = lambda L: sum(c == "CAT-SCAN" for _, c in L)
    print(f"{det.upper()}: {len(scan)} fluxos CAT-SCAN | duração < 0,05 s: {len(curtos)} (acertos {acertos(curtos)}) | demais: {len(longos)} (acertos {acertos(longos)})")