"""
Fatia as posições 101-300 dos pools de validação (IF e SVM) para desempatar v6 x v7
ANTES do teste final.

Uso: rode na pasta onde estão
  - prompts_piloto_300.json          (pool do IF)
  - prompts_piloto_300_svm.json      (pool do SVM)
  - exemplos_few_shot_v6_if.json e exemplos_few_shot_v7_sem_sintetico.json

Gera:
  - prompts_val_101_300_IF.json
  - prompts_val_101_300_SVM.json

Esses fluxos NÃO servem como estimativa de desempenho final (já foram avaliados com a
configuração antiga e seus erros motivaram o desenho do v5/v6). Servem só para comparar
v6 e v7 entre si, com o mesmo conjunto de fluxos.
"""
import json
import os

POOLS = {
    "IF": "prompts_piloto_300.json",
    "SVM": "prompts_piloto_300_svm.json",
}
FEWSHOTS = [
    "exemplos_few_shot_v6_if.json",
    "exemplos_few_shot_v7_sem_sintetico.json",
]
INICIO, FIM = 100, 300          # posições 101 a 300 (índices Python)


def ids_dos_fewshots(caminhos):
    ids = set()
    for caminho in caminhos:
        if not os.path.exists(caminho):
            raise FileNotFoundError(
                f"Não encontrei {caminho}. Sem ele não dá para garantir que nenhum exemplo "
                "do prompt seja avaliado. Coloque o arquivo na pasta e rode de novo.")
        with open(caminho, encoding="utf-8") as f:
            dados = json.load(f)
        for conteudo in dados.values():
            for ex in (conteudo if isinstance(conteudo, list) else [conteudo]):
                if ex.get("flow_id_interno") is not None:
                    ids.add(int(ex["flow_id_interno"]))
    return ids


ids_excluir = ids_dos_fewshots(FEWSHOTS)
print(f"IDs de few-shot (v6 e v7) a excluir: {len(ids_excluir)}\n")

for det, caminho in POOLS.items():
    with open(caminho, encoding="utf-8") as f:
        pool = json.load(f)
    assert len(pool) >= FIM, f"{caminho} tem só {len(pool)} fluxos; esperava pelo menos {FIM}"

    fatia = pool[INICIO:FIM]
    removidos = [p for p in fatia if int(p["flow_id_interno"]) in ids_excluir]
    fatia = [p for p in fatia if int(p["flow_id_interno"]) not in ids_excluir]

    saida = f"prompts_val_101_300_{det}.json"
    with open(saida, "w", encoding="utf-8") as f:
        json.dump(fatia, f, ensure_ascii=False, indent=2)

    n_fp = sum(p["categoria_esperada_gabarito"] == "CAT-INDETERMINADO" for p in fatia)
    print(f"{det}: pool de {len(pool)} -> fatia 101-300 ({INICIO}:{FIM}) -> "
          f"{len(removidos)} removido(s) por serem few-shot -> {len(fatia)} fluxos")
    print(f"     falsos positivos (CAT-INDETERMINADO): {n_fp} ({100*n_fp/len(fatia):.1f}%)")
    print(f"     salvo em: {saida}\n")

print("Próximo passo: rode o Estágio 4 (preset F_v6_sem_cot) nesses arquivos, uma vez com o")
print("few-shot v6 e outra com o v7, para IF e SVM, mantendo o resto idêntico.")
