"""
Checagem rápida ANTES de rodar o teste final (300 fluxos inéditos). Não chama o modelo e não altera arquivos.

Uso (PowerShell, na pasta do projeto onde estão os prompts e os few-shots):
    python checar_antes_do_teste_final.py
    python checar_antes_do_teste_final.py --fewshot exemplos_few_shot_v6_if.json   # o arquivo que você vai usar

O que confere:
  1. cada prompts_final_300_*.json tem 300 fluxos, ids únicos e os campos que o Estágio 4 espera;
  2. composição por categoria e proporção de falsos positivos (CAT-INDETERMINADO);
  3. nenhum fluxo final aparece como exemplo no few-shot que você vai usar (FALHA) nem em outras versões (aviso);
  4. nenhum fluxo final aparece nos pools de ajuste/validação (prompts_piloto_*.json, prompts_val_*.json);
  5. nenhum rótulo original do dataset dentro do texto do prompt;
  6. parâmetros do script (modelo, temperatura, semente, num_ctx, num_predict) e presença do extrator robusto;
  7. as pastas de saída do teste final não existem ainda (senão o cache/checkpoint misturaria rodadas).
Imprime o SHA-256 do script, para registrar no relatório.
"""
import argparse
import glob
import hashlib
import json
import os
import re
import sys

FINAIS = {"IF": "prompts_final_300_if.json", "SVM": "prompts_final_300_svm.json"}
SAIDAS = {"IF": "estagio4_final_IF", "SVM": "estagio4_final_SVM"}
SCRIPT = "E_cot_negativo_llm_extrator_robusto.py"
ESPERADO = {"MODELO": "llama3.1:8b", "TEMPERATURE": 0.0, "SEED": 42, "NUM_CTX": 8192}
ROTULOS = ["BENIGN", "DoS Hulk", "DoS GoldenEye", "DoS slowloris", "DoS Slowhttptest", "DDoS", "PortScan", "FTP-Patator", "SSH-Patator",
           "Web Attack - Brute Force", "Web Attack - XSS", "Web Attack - Sql Injection", "Infiltration", "Heartbleed", "Bot"]
CAMPOS = ["flow_id_interno", "categoria_esperada_gabarito", "texto_serializado", "prompt_completo"]
falhas, avisos = [], []


def ok(msg): print(f"  [OK]    {msg}")
def falha(msg): falhas.append(msg); print(f"  [FALHA] {msg}")
def aviso(msg): avisos.append(msg); print(f"  [aviso] {msg}")


def ids_fewshot(caminho):
    with open(caminho, encoding="utf-8") as f:
        d = json.load(f)
    return {int(ex["flow_id_interno"]) for v in d.values() for ex in (v if isinstance(v, list) else [v]) if ex.get("flow_id_interno") is not None}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fewshot", nargs="*", default=["exemplos_few_shot_v6_if.json", "exemplos_few_shot_v7_sem_sintetico.json"],
                    help="few-shot(s) que podem ser usados no teste final (sobreposição = FALHA)")
    ap.add_argument("--script", default=SCRIPT)
    a = ap.parse_args()

    # few-shots: os escolhidos (falha) e os demais (aviso)
    fs_alvo, fs_outros = {}, {}
    for f in sorted(glob.glob("exemplos_few_shot*.json")):
        (fs_alvo if os.path.basename(f) in [os.path.basename(x) for x in a.fewshot] else fs_outros)[f] = ids_fewshot(f)
    for f in a.fewshot:
        if not os.path.exists(f):
            falha(f"few-shot não encontrado: {f}")
    pools_antigos = {}
    for f in sorted(glob.glob("prompts_piloto_*.json") + glob.glob("prompts_val_*.json")):
        try:
            pools_antigos[f] = {int(p["flow_id_interno"]) for p in json.load(open(f, encoding="utf-8"))}
        except (OSError, ValueError, KeyError, TypeError):
            aviso(f"não consegui ler {f}")

    carregados = {}
    for det, caminho in FINAIS.items():
        print(f"\n=== {det}: {caminho} ===")
        if not os.path.exists(caminho):
            falha(f"{caminho} não existe (rode o estagio3_v3_prompts_teste_final.ipynb e baixe o arquivo)")
            continue
        with open(caminho, encoding="utf-8") as f:
            itens = json.load(f)
        carregados[det] = itens
        ids = [i.get("flow_id_interno") for i in itens]
        (ok if len(itens) == 300 else falha)(f"{len(itens)} fluxos" + ("" if len(itens) == 300 else " (esperado 300)"))
        (ok if len(set(ids)) == len(ids) else falha)("ids únicos" if len(set(ids)) == len(ids) else "há flow_id repetido")
        faltando = [c for c in CAMPOS if any(c not in i for i in itens)]
        (ok if not faltando else falha)("campos esperados presentes" if not faltando else f"campos ausentes: {faltando}")
        cats = {}
        for i in itens:
            cats[i.get("categoria_esperada_gabarito")] = cats.get(i.get("categoria_esperada_gabarito"), 0) + 1
        fp = cats.get("CAT-INDETERMINADO", 0)
        print("          composição:", ", ".join(f"{c.replace('CAT-', '')}={n}" for c, n in sorted(cats.items(), key=lambda x: -x[1])))
        (ok if 45 <= fp <= 75 else aviso)(f"falsos positivos (INDETERMINADO): {fp} ({100*fp/len(itens):.0f}%), esperado perto de 20%")
        idset = {int(x) for x in ids if x is not None}
        for f, s in fs_alvo.items():
            c = idset & s
            (falha if c else ok)(f"sobreposição com {os.path.basename(f)}: {len(c)} fluxo(s) {sorted(c)[:5] if c else ''}")
        for f, s in fs_outros.items():
            c = idset & s
            if c: aviso(f"sobreposição com {os.path.basename(f)} (versão não escolhida): {sorted(c)[:5]}")
        for f, s in pools_antigos.items():
            c = idset & s
            (falha if c else ok)(f"sobreposição com {f}: {len(c)} fluxo(s)" + (f" {sorted(c)[:5]}" if c else ""))
        vazou = [i["flow_id_interno"] for i in itens if any(re.search(r"\b" + re.escape(r) + r"\b", i.get("prompt_completo", "")) for r in ROTULOS)]
        (falha if vazou else ok)("rótulo original aparece no prompt de " + str(vazou[:5]) if vazou else "nenhum rótulo original dentro do prompt")
        pasta = SAIDAS[det]
        if os.path.isdir(pasta) and os.listdir(pasta):
            falha(f"a pasta de saída '{pasta}' já tem arquivos (cache/checkpoint misturariam rodadas): use outra ou esvazie")
        else:
            ok(f"pasta de saída '{pasta}' livre")
    if len(carregados) == 2:
        comuns = {int(i["flow_id_interno"]) for i in carregados["IF"]} & {int(i["flow_id_interno"]) for i in carregados["SVM"]}
        print(f"\n  (informativo) fluxos presentes nos dois pools finais: {len(comuns)}; é normal, cada detector marca os seus.")

    print(f"\n=== Script: {a.script} ===")
    if not os.path.exists(a.script):
        falha(f"{a.script} não encontrado")
    else:
        txt = open(a.script, encoding="utf-8").read()
        print("  SHA-256:", hashlib.sha256(open(a.script, "rb").read()).hexdigest())
        for nome, esp in ESPERADO.items():
            m = re.search(rf"^{nome}\s*=\s*(.+?)\s*(#.*)?$", txt, re.M)
            val = m.group(1).strip().strip('"\'') if m else None
            try: igual = val is not None and (float(val) == float(esp))
            except ValueError: igual = val == str(esp)
            (ok if igual else falha)(f"{nome} = {val} (esperado {esp})")
        m = re.search(r"^NUM_PREDICT\s*=\s*(\d+)", txt, re.M)
        print(f"  [info]  NUM_PREDICT = {m.group(1) if m else '?'} (300 é o valor usado nas rodadas mais recentes)")
        if "_primeira_ocorrencia" in txt:
            ok("extrator robusto presente")
        else:
            aviso("extrator robusto AUSENTE: pode rodar, mas F1 e matriz gravados sairão da leitura antiga; "
                  "recomendado usar E_cot_negativo_llm_extrator_robusto.py (ou reavalie depois com reavaliar_extracao.py)")

    print("\n" + "=" * 60)
    if falhas:
        print(f"{len(falhas)} FALHA(S): não rode o teste final ainda.")
        for f in falhas: print("  -", f)
        sys.exit(1)
    print("Nenhuma falha." + (f" {len(avisos)} aviso(s) para ler acima." if avisos else ""))
    print("Antes de rodar: decida v6 ou v7 e não mude mais a configuração depois de ver o resultado.")


if __name__ == "__main__":
    main()
