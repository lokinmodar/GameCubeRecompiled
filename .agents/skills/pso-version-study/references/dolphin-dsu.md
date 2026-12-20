# Controle de validações no Dolphin

Use o [servidor DSU de teste](../scripts/dolphin_dsu.py) quando uma validação em execução precisar de dois controles ou pressões com duração repetível. Ele recebe pulsos pelo endereço local `127.0.0.1`, registra cada um em JSONL e libera o controle ao terminar o intervalo. Confirme o contexto do menu por uma captura antes de enviar a próxima sequência.

1. Rode `python -B dolphin_dsu.py CONTROLLERS.json serve` em um processo separado, com saída em uma pasta local vazia. O JSON informa a porta DSU e a porta de comando.
2. Crie um perfil de teste para cada revisão e abra o Dolphin com `-u PROFILE -e ISO -b`. Em `Config/DSUClient.ini`, use a seção `[Server]`, com `Enabled = True` e `Entries = PSOTest:127.0.0.1:PORT;`, usando a porta gerada.
3. Configure dois controles GameCube padrão no perfil. Os dispositivos são `DSUClient/0/PSOTest` e `DSUClient/1/PSOTest`. Mapeie A/B para `Cross`/`Circle`, Start para `Options`, L para `L2` e as direções para `Left X-`, `Left X+`, `Left Y+` e `Left Y-`. Nas versões Windows em que teclas sintéticas não chegam ao jogo, a interface DSU permite a navegação emulada por pulsos.
4. Use `python -B dolphin_dsu.py CONTROLLERS.json status` para conferir o registro dos dois controles. Use `press 1 A --seconds 0.13` ou `press 2 START` após o caminho para comandar o controle. Use `stop` para encerrar o servidor ao final.
5. Mantenha os cartões e perfis de teste separados dos saves pessoais. Registre as ISOs, o estado dos personagens e as capturas verificadas. O log de entradas registra a sequência e duração, e as telas demonstram as transições observadas.

A captura DSU não fixa o número de quadros em cada pulso. Comparações de telas devem conferir os estados intermediários porque a taxa de emulação e a duração das animações podem variar.
