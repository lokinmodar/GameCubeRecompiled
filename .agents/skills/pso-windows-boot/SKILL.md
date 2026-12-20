---
name: pso-windows-boot
description: Build and diagnose the GameCube PSO Plus Windows boot from a locally supplied DOL. Use to verify DOL provenance, compile large generated Rust modules, and capture boot evidence.
---

# Testar o boot do PSO Plus no Windows

1. Use [identify-disc.py](scripts/identify-disc.py) com a ISO local e o `PsoV3.dol`. Confirme `GPOE8P`, revisão `2` e igualdade do hash com o arquivo listado na FST.
2. Rode `cargo build -p gcrecomp-cli` e use `gcrecomp recompile --dol-file DOL --output-dir GENERATED`. Mantenha o DOL, o Rust gerado e a imagem de memória fora do checkout.
3. Tente compilar o executável em uma cópia privada do workspace. Se o `rustc` atingir o limite de memória, use [split-rust.py](scripts/split-rust.py) com o caminho da cópia, `GENERATED/recompiled.rs` e `--chunk-bytes 6000000`. O script exige uma cópia sem `recompiled/shards` e substitui nela o Rust da crate `recompiled`. Compile com `cargo build -p game -p gcrecomp-runtime --features sdl2/bundled`.
4. Use [run-retrace-game.ps1](scripts/run-retrace-game.ps1) com `-Exe`, a `SDL2.dll` do build via `-Sdl`, uma pasta nova via `-Out` e `-Seconds` superior a `GCRECOMP_BOOT_TIMEOUT_SECS`. Anote o primeiro endereço do limite, as retomadas de contexto e a imagem da janela. O log e a captura são locais.
5. Se a build abortar por estouro da pilha, use o depurador Windows para recuperar a pilha nativa e identificar funções convidadas repetidas. Cruze o PC e o LR com a emissão, o DOL e, quando disponível, o mapa da mesma revisão.

O primeiro menu precisa aparecer na imagem do jogo para ser registrado como alcançado.
