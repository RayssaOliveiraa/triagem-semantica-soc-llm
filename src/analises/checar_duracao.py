"""
Mede se fluxos de duração muito curta (< 0,05 s) são classificados pior, em TODAS as categorias.

No teste final, 30 dos 53 fluxos de CAT-SCAN tinham duração < 0,05 s, e o Llama não acertou nenhum.
Este script mostra se o problema é só de CAT-SCAN ou se atinge outras categorias.

Uso (PowerShell, na pasta do projeto):
    python checar_duracao.py
    python checar_duracao.py --limite 0.05

Lê estagio4_final_IF\\resultados_*.json, estagio4_final_SVM\\resultados_*.json e prompts_final_300_if/svm.json.
Não chama o modelo e não altera nenhum arquivo.
"""
import argparse
import glob
import json
import os
import re
from collections import Counter

PASTAS = (("IF", "estagio4_final_IF", "prompts_final_300_if.json"),
          ("SVM", "estagio4_final_SVM", "prompts_final_300_svm.json"))


def duracao(texto):
    m = re.search(r"~([\d.]+) segundos", texto)
    return float(m.group(1)) if m else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--limite", type=float, default=0.05, help="duração (s) abaixo da qual o fluxo é 'ultracurto'")
    a = ap.parse_args()
    for det, pasta, prompts in PASTAS:
        arq = sorted(glob.glob(os.path.join(pasta, "resultados_*.json")))
        if not arq or not os.path.exists(prompts):
            print(f"[{det}] arquivos não encontrados ({pasta}, {prompts}); pulado.")
            continue
        res = json.load(open(arq[-1], encoding="utf-8"))
        prm = {p["flow_id_interno"]: p for p in json.load(open(prompts, encoding="utf-8"))}
        linhas = []
        for r in res:
            d = duracao(prm[r["flow_id_interno"]]["texto_serializado"])
            if d is None:
                continue
            linhas.append(dict(esp=r["categoria_esperada_gabarito"], prev=r["categoria_prevista_llm"], ok=bool(r["acertou"]), curto=d < a.limite))
        print("=" * 74)
        print(f"{det}: {len(linhas)} fluxos | limite: duração < {a.limite} s")
        for nome, grupo in (("ultracurtos", [x for x in linhas if x["curto"]]), ("demais", [x for x in linhas if not x["curto"]])):
            ac = sum(x["ok"] for x in grupo)
            print(f"  {nome:12} n={len(grupo):3}  acertos={ac:3}  ({100 * ac / len(grupo):.1f}%)" if grupo else f"  {nome:12} n=0")
        print("  por categoria (gabarito):  ultracurtos acertos/n   |   demais acertos/n")
        for c in sorted({x["esp"] for x in linhas}):
            cu = [x for x in linhas if x["esp"] == c and x["curto"]]
            cd = [x for x in linhas if x["esp"] == c and not x["curto"]]
            f = lambda g: f"{sum(x['ok'] for x in g):3}/{len(g):<3}" if g else "  —  "
            print(f"    {c:20} {f(cu):>12}            {f(cd):>12}")
        cur = [x for x in linhas if x["curto"]]
        if cur:
            erros = Counter((x["esp"].replace("CAT-", ""), (x["prev"] or "NENHUMA").replace("CAT-", "")) for x in cur if not x["ok"])
            print("  erros nos ultracurtos (gabarito -> previsto):", dict(erros.most_common(6)))
    print("\nLeitura: se só CAT-SCAN cair nos ultracurtos, é um problema dessa categoria; se outras também caírem, é um ponto fraco geral da serialização.")


if __name__ == "__main__":
    main()
