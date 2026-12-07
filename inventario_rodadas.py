#!/usr/bin/env python3
"""
inventario_rodadas.py — inventaria as execuções do Estágio 4 gravadas em disco.

Para que serve: dar rastreabilidade a cada número do Capítulo 5 e do Apêndice E.
O script lê todos os metricas_*.json de todas as subpastas e imprime, para cada
execução, a data, o pool de alertas, o arquivo de exemplos few-shot, o
experimento, o número de alertas, os acertos e o F1 macro.

Com isso, qualquer número do texto pode ser associado à execução que o produziu:
basta localizar a linha cujo n e cujos acertos correspondem. É o mesmo princípio
da tabela "qual arquivo sustenta qual número" do README, aplicado execução por
execução.

Complementa o resumo_rodadas.csv, produzido por src/reavaliar_extracao.py. Os
dois leem os mesmos arquivos, com finalidades distintas: o resumo consolida as
métricas e reaplica os três extratores de categoria, enquanto este script
inventaria o que existe, sem reprocessar as respostas, e aceita filtro e
exportação.

Uso:
    python3 inventario_rodadas.py
    python3 inventario_rodadas.py --raiz resultados
    python3 inventario_rodadas.py --contendo v2      # só as que usam few-shot v2
    python3 inventario_rodadas.py --csv inventario.csv
"""

import argparse
import csv
import json
import sys
from pathlib import Path


def ler(caminho: Path):
    """Extrai de um metricas_*.json a linha do inventário. Tolera formatos
    antigos, em que alguns campos podem faltar."""
    try:
        d = json.loads(caminho.read_text(encoding="utf-8"))
    except Exception as e:
        return {"arquivo": caminho.name, "pasta": str(caminho.parent),
                "erro": f"{type(e).__name__}: {e}"}

    final = d.get("final") or {}
    # o nome do arquivo guarda a data: metricas_resultados_<pool>_<exp>_<data>_<hora>.json
    partes = caminho.stem.split("_")
    data = ""
    for i, p in enumerate(partes):
        if len(p) == 8 and p.isdigit() and p.startswith("202"):
            data = p + ("_" + partes[i + 1] if i + 1 < len(partes) else "")
            break

    return {
        "data": data,
        "pasta": caminho.parent.name,
        "experimento": d.get("experimento", ""),
        "prompts": d.get("prompts", ""),
        "few_shot": d.get("few_shot", ""),
        "n": final.get("n", ""),
        "acertos": final.get("acertos", ""),
        "acuracia": final.get("acuracia", ""),
        "macro_f1": final.get("macro_f1", ""),
        "excluidos_de": d.get("excluidos_de", ""),
        "arquivo": caminho.name,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--raiz", type=Path, default=Path("."),
                    help="pasta a partir da qual procurar (padrão: a pasta atual)")
    ap.add_argument("--contendo", default=None,
                    help="mostra só as execuções cujo few-shot ou pool contenha este texto")
    ap.add_argument("--csv", type=Path, default=None,
                    help="também grava o inventário neste arquivo .csv")
    args = ap.parse_args()

    if not args.raiz.is_dir():
        sys.exit(f"não achei a pasta {args.raiz}")

    arquivos = [p for p in sorted(args.raiz.rglob("metricas_*.json"))
                if p.is_file() and not any(x in p.parts for x in (".git", "__pycache__"))]
    if not arquivos:
        sys.exit(f"nenhum metricas_*.json encontrado a partir de {args.raiz.resolve()}")

    linhas = [ler(p) for p in arquivos]
    erros = [l for l in linhas if "erro" in l]
    linhas = [l for l in linhas if "erro" not in l]

    if args.contendo:
        alvo = args.contendo.lower()
        linhas = [l for l in linhas
                  if alvo in str(l["few_shot"]).lower() or alvo in str(l["prompts"]).lower()]

    linhas.sort(key=lambda l: (str(l["data"]), str(l["pasta"])))

    print(f"{len(linhas)} execução(ões) encontrada(s) a partir de {args.raiz.resolve()}\n")
    cab = f"{'data':16} {'n':>4} {'acertos':>8} {'acur.':>7} {'F1':>7}  {'few-shot':34} {'pool':38} {'experimento'}"
    print(cab)
    print("-" * len(cab))
    for l in linhas:
        ac = f"{100*l['acuracia']:.1f}%" if isinstance(l["acuracia"], (int, float)) else ""
        f1 = f"{l['macro_f1']:.4f}" if isinstance(l["macro_f1"], (int, float)) else ""
        print(f"{str(l['data']):16} {str(l['n']):>4} {str(l['acertos']):>8} {ac:>7} {f1:>7}  "
              f"{str(l['few_shot'])[:34]:34} {str(l['prompts'])[:38]:38} {l['experimento']}")

    if erros:
        print(f"\n{len(erros)} arquivo(s) não puderam ser lidos:")
        for e in erros:
            print(f"  {e['pasta']}\\{e['arquivo']}: {e['erro']}")

    if args.csv:
        campos = ["data", "pasta", "experimento", "prompts", "few_shot", "n",
                  "acertos", "acuracia", "macro_f1", "excluidos_de", "arquivo"]
        with open(args.csv, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=campos)
            w.writeheader()
            for l in linhas:
                w.writerow({k: l.get(k, "") for k in campos})
        print(f"\nGravado: {args.csv}")

    print("\nCOMO LER: para rastrear um número do texto, localize a linha cujo 'n' e")
    print("cujos 'acertos' correspondem a ele. A coluna 'few-shot' identifica a versão")
    print("do prompt e a coluna 'pool' identifica o conjunto de alertas, de modo que as")
    print("três juntas determinam a configuração da execução. Rodadas com a mesma")
    print("configuração e mesma data produzem o mesmo resultado, porque todo o Estágio 4")
    print("usa temperatura 0 e semente 42.")


if __name__ == "__main__":
    main()
