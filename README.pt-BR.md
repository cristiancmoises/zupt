<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# ZUPT

<img src="gui/assets/zupt-wordmark.png" alt="ZUPT — Compress &amp; Protect" width="320">

**Backups compactados e verificáveis, com criptografia pós-quântica opcional.**

[English](README.md) | [Português do Brasil](README.pt-BR.md)

[Downloads](https://github.com/cristiancmoises/zupt/releases/tag/v5.2.12) ·
[Instalação](INSTALL.md) · [Guia de usuário](docs/GUIA_USUARIO.pt-BR.md) ·
[Changelog](CHANGELOG.md) · [Segurança](SECURITY.md) ·
[Site](https://zupt.securityops.co)

O ZUPT reúne arquivos e diretórios em contêineres `.zupt` com o codec
VaptVupt, criptografia autenticada opcional e processamento com múltiplas
threads. A ferramenta de linha de comando, o SDK com ABI C e a interface de
desktop em Qt são implementados em Rust.

> **Situação da versão.** A versão atual é o **ZUPT 5.2.12**. Ela adiciona
> o cofre somente leitura do desktop para imagens, vídeo, áudio, PDF, texto e
> documentos Office, volta a gravar quadros do VaptVupt 2.65.14 com os
> estágios de entropia e o parsing ótimo do 5.2.10 e reforça o tratamento de
> buffers seguros. Arquivos e chaves existentes dispensam
> conversão. Veja as [mudanças](CHANGELOG.md). Para reproduzir os pacotes
> publicados, compile a partir da tag assinada `v5.2.12`.

## Destaques

- **Compressão e integridade.** Compressão VaptVupt com detecção de
  corrupção; `zupt test` verifica um arquivo sem extraí-lo.
- **Criptografia autenticada.** Proteja novos arquivos com senha ou chave
  de destinatário.
- **Chaves pós-quânticas.** Novas chaves usam ML-KEM-1024; o modo
  recomendado `--pq` o combina com X25519.
- **Primitivas verificadas formalmente.** Em x86-64 Linux, a comparação de
  MACs, o AES-256-CTR, a rejeição implícita do ML-KEM e a troca condicional
  do X25519 usam assembly verificado pelo Jasmin.
- **Aplicativo de desktop e cofre de mídia.** Interface em Rust/Qt Quick,
  com um cofre para ver fotos, vídeos, áudio, PDFs, documentos Office e texto
  UTF-8 dentro de arquivos criptografados.
- **Compilação offline.** As dependências acompanham o código-fonte e o
  Cargo usa `--locked --offline`.

## Início rápido

Crie um arquivo, liste seu conteúdo, teste a integridade e restaure os dados:

```sh
zupt compress backup.zupt documentos/
zupt list backup.zupt
zupt test backup.zupt
mkdir -p restaurado
zupt extract -o restaurado backup.zupt
```

Para criptografar um backup, informe a senha de forma interativa:

```sh
zupt compress --password-prompt criptografado.zupt documentos/
mkdir -p restaurado-criptografado
zupt extract --password-prompt -o restaurado-criptografado criptografado.zupt
```

Arquivos sem criptografia detectam corrupção acidental, mas não oferecem
confidencialidade nem autenticação criptográfica. Preserve os dados originais
até conferir uma cópia restaurada. Consulte `zupt --help`, `man zupt` e o
[guia de usuário](docs/GUIA_USUARIO.pt-BR.md) para arquivos de senha,
criptografia pós-quântica e outras opções.

## Instalação

Baixe os bundles da CLI, da interface gráfica e os pacotes nativos na
[página de releases](https://github.com/cristiancmoises/zupt/releases/tag/v5.2.12).
Verifique a assinatura destacada de `SHA256SUMS` e depois confira o pacote
baixado. O [INSTALL.md](INSTALL.md) traz os requisitos de cada plataforma, a
verificação das somas e as instruções de instalação. A CI da tag testou o DMG
no macOS, mas o download público para macOS arm64 é um bundle portátil `.zupt`.

| Plataforma | Origem |
| --- | --- |
| openSUSE Tumbleweed | Pacotes comunitários no [OBS `home:cabelo:innovators`](https://build.opensuse.org/project/show/home:cabelo:innovators) ([página do pacote](https://software.opensuse.org/package/zupt)) |
| GNU Guix | Definições de pacotes e configuração no [canal Security Ops](https://git.securityops.com.br/cristiancmoises/securityops-channel) |
| Outras plataformas | Downloads da release ou [compilação a partir da fonte](#compilação-a-partir-da-fonte) |

Agradecemos a Alessandro de Oliveira Faria
([Cabelo](https://build.opensuse.org/users/cabelo)) pela ajuda na manutenção do
pacote comunitário para openSUSE.

## Criptografia e compatibilidade

- Novas chaves nativas usam ML-KEM-1024, combinado com X25519 no modo
  recomendado `--pq`. Chaves e arquivos ML-KEM-768 continuam legíveis;
  arquivos criptografados com uma chave antiga mantêm seu perfil. Novas
  chaves e arquivos exigem o leitor atualizado.
- Arquivos sem criptografia continuam no formato 1.6. Novos arquivos
  criptografados usam o formato 1.7 e exigem o ZUPT 5.2.11 ou um leitor mais
  recente compatível.
- O ZUPT 5.2.11 restaura backups criptografados antigos. Confira a
  restauração com suas chaves existentes antes de desativar uma instalação
  anterior.

O [perfil PQ versionado](THREAT_MODEL.md#current-rust-native-pq-profile)
documenta migração, compatibilidade e limites de validação.

## Codec VaptVupt 2.65.14

O ZUPT 5.2.12 grava os quadros do codec VaptVupt 2.65.14. O codificador é o
codificador Rust do VaptVupt Codec 3.0.0 (tag assinada `v3.0.0`), incluído em
`rust/vendor`, cuja saída é idêntica byte a byte à do codificador C 2.65.14
nos três modos, com e sem o filtro de desvios. Assim, os níveis 3 a 9
recuperam os estágios de entropia Huffman/ANS, e os níveis 8 e 9 o parsing
ótimo, ausentes no gravador Rust do 5.2.11. O decodificador Rust do próprio
ZUPT, que acompanha o 2.65.14, lê os quadros. Uma versão futura do ZUPT
adotará o codec 3.0 completo em Rust. O formato de quadros v1 não mudou: o ZUPT
lê os quadros gravados pela ferramenta de linha de comando do codec nos três
modos, com BCJ e com threads, e o ZUPT 5.2.10 e o 5.2.11 leem os novos
arquivos. Arquivos existentes dispensam migração; arquivos sem
criptografia continuam no formato 1.6 e os novos cifrados no 1.7.

## Compressão e velocidade comparadas a outras ferramentas

Medido em 24 de dezembro de 2026 com o codificador da versão 5.2.12 num Intel
Core i7-13700HX (24 threads, 16 GB de RAM) com GNU Guix, com entrada e saída em
tmpfs. Cada ferramenta arquiva o mesmo diretório e o restaura; cada restauração
foi comparada com a entrada por `diff -r`. Compressores de fluxo único rodam
como `tar -c | compressor` e `descompressor | tar -x` (GNU tar 1.35), então
todos os tempos incluem o arquivamento. O ZUPT grava arquivos sem criptografia,
com somas por bloco e trailer de integridade. Os tempos são o melhor de duas
execuções; a taxa é o tamanho da entrada dividido pelo do arquivo (maior é
melhor) e MB/s conta bytes de entrada (1 MB = 10^6). Versões: gzip 1.14, bzip2
1.0.8, xz 5.4.5, zstd 1.5.7, brotli 1.2.0, lz4 1.10.0 e 7-Zip 26.04.

Entradas: o [corpus Silesia](https://sun.aei.polsl.pl/~sdeor/corpus/silesia.zip)
(12 arquivos, 211,9 MB, SHA-256 de `silesia.zip`
`0626e25f45c0ffb5dc801f13b7c82a3b75743ba07e3a71835a41e3d9f63c77af`), o
[enwik8](http://mattmahoney.net/dc/enwik8.zip) (100 MB de XML da Wikipédia,
SHA-256 de `enwik8.zip`
`547994d9980ebed1288380d652999f38a14fe291a6247c157c3d33d4932534bc`) e a árvore
de fontes candidata do ZUPT 5.2.12 (`git archive 8d4731f`, 2.631 arquivos,
38,1 MB).

Silesia, uma thread:

| Ferramenta (1 thread) | Taxa | Compressão MB/s | Descompressão MB/s |
| --- | --: | --: | --: |
| **ZUPT -l 7 (padrão)** | 3.12 | 29 | 130 |
| **ZUPT -l 9** | 3.36 | 1.6 | 129 |
| **ZUPT -l 9 --solid** | 3.33 | 1.4 | 127 |
| tar + gzip -6 | 3.11 | 40 | 394 |
| tar + gzip -9 | 3.13 | 17 | 387 |
| tar + bzip2 -9 | 3.88 | 15 | 42 |
| tar + xz -6 | 4.31 | 3.4 | 93 |
| tar + xz -9 | 4.35 | 3.1 | 93 |
| tar + zstd -3 | 3.20 | 228 | 1116 |
| tar + zstd -19 | 4.01 | 3.0 | 1080 |
| tar + brotli -q 9 | 3.75 | 8.0 | 515 |
| tar + lz4 | 2.10 | 1257 | 1836 |
| 7-Zip -mx9 (LZMA2) | 4.35 | 3.2 | 111 |

Taxa em cada entrada, uma thread:

| Ferramenta | Silesia | enwik8 | Fonte do ZUPT |
| --- | --: | --: | --: |
| **ZUPT -l 7 (padrão)** | 3.12 | 2.72 | 3.06 |
| **ZUPT -l 9** | 3.36 | 2.94 | 3.17 |
| **ZUPT -l 9 --solid** | 3.33 | 2.94 | 4.22 |
| tar + gzip -6 | 3.11 | 2.74 | 3.48 |
| tar + gzip -9 | 3.13 | 2.74 | 3.52 |
| tar + bzip2 -9 | 3.88 | 3.45 | 4.32 |
| tar + xz -6 | 4.31 | 3.79 | 4.81 |
| tar + xz -9 | 4.35 | 4.02 | 4.91 |
| tar + zstd -3 | 3.20 | 2.82 | 3.92 |
| tar + zstd -19 | 4.01 | 3.71 | 4.75 |
| tar + brotli -q 9 | 3.75 | 3.37 | 4.52 |
| tar + lz4 | 2.10 | 1.75 | 2.60 |
| 7-Zip -mx9 (LZMA2) | 4.35 | 4.03 | 4.93 |

Silesia com as 24 threads (`-t 0`, `-T0`; o 7-Zip usa suas threads padrão):

| Ferramenta (24 threads) | Taxa | Compressão MB/s | Descompressão MB/s |
| --- | --: | --: | --: |
| **ZUPT -l 7 (padrão)** | 3.12 | 95 | 402 |
| **ZUPT -l 9** | 3.36 | 3.8 | 242 |
| tar + xz -6 -T0 | 4.28 | 19 | 441 |
| tar + zstd -19 -T0 | 4.01 | 12 | 1116 |
| tar + zstd -3 -T0 | 3.20 | 1235 | 1177 |
| 7-Zip -mx9 (LZMA2) | 4.35 | 5.2 | 112 |

O que os números mostram:

- No nível padrão o ZUPT comprime como o `gzip -6`/`-9` e restaura entre um
  quarto e um terço da velocidade do gzip. O `zstd -3` é mais rápido, com taxa
  melhor.
- `-l 9` gera os menores arquivos do ZUPT, mas comprime devagar. bzip2,
  brotli, zstd -19, xz e 7-Zip geram arquivos menores nas três entradas.
- `--solid` faz diferença com muitos arquivos pequenos: no nível 9 leva a
  árvore de fontes de 3,17 a 4,22.
- Nenhuma das outras ferramentas cifra ou autentica o arquivo. O nível de
  compressão não altera a criptografia, a verificação de integridade nem a
  verificação por membro do ZUPT; as tabelas medem apenas o custo da
  compressão.

Até o 5.2.11 o gravador Rust emitia tokens LZ simples em todos os níveis; na
árvore de fontes chegava a 2,48 no nível padrão. O 5.2.12 restaura os estágios
de entropia do codec ([mudanças](CHANGELOG.md)). `zupt bench --compare` faz uma
comparação rápida embutida com gzip, lz4 e zstd numa pequena amostra gerada.

## Aplicativo de desktop e cofre de mídia

O aplicativo de desktop usa Rust e Qt Quick. Ele recupera as abas escuras e o
sublinhado ciano da 5.2.10, exibe a logo completa ZUPT “Compress & Protect” e
indica na barra inferior se a CLI está disponível. Configuração e uso estão
no [guia da GUI](gui/README.md).

**Cofre de mídia (5.2.12).** Em **Extract**, escolha um `.zupt`
criptografado, informe a senha ou selecione a chave privada correspondente e
clique em **Open vault**. Navegue por fotos, GIFs e WebPs animados, assista a
vídeos, ouça áudio e leia PDFs, documentos Office (DOCX, XLSX, PPTX, DOC, XLS, PPT, ODF, RTF) e texto UTF-8 na própria janela. **Lock vault**, Esc, minimizar ou fechar a janela
encerra a sessão. Veja os
[formatos, limites de memória e requisitos do Qt](docs/GUIA_USUARIO.pt-BR.md#cofre-de-mídia).
O cofre apenas lê: nunca altera o arquivo nem grava o que mostra.

![Galeria do cofre do ZUPT-GUI com miniaturas JPEG, PNG, BMP, GIF e WebP, vídeos e um arquivo comum](docs/images/vault-gallery.png)

Todos os formatos que o cofre exibe, abertos a partir de um único arquivo
protegido por senha. Os vídeos aparecem em reprodução, depois de pausar,
silenciar e avançar.

| Imagens | | |
| --- | --- | --- |
| [![JPEG](docs/images/formats/vault-jpg.png)](docs/images/formats/vault-jpg.png)<br>JPEG | [![PNG](docs/images/formats/vault-png.png)](docs/images/formats/vault-png.png)<br>PNG | [![BMP](docs/images/formats/vault-bmp.png)](docs/images/formats/vault-bmp.png)<br>BMP |
| [![GIF animado](docs/images/vault-gif.png)](docs/images/vault-gif.png)<br>GIF animado | [![WebP animado](docs/images/vault-webp.png)](docs/images/vault-webp.png)<br>WebP animado | |

| Vídeos | | |
| --- | --- | --- |
| [![MP4](docs/images/vault-mp4.png)](docs/images/vault-mp4.png)<br>MP4 | [![MOV](docs/images/formats/vault-mov.png)](docs/images/formats/vault-mov.png)<br>MOV | [![M4V](docs/images/formats/vault-m4v.png)](docs/images/formats/vault-m4v.png)<br>M4V |
| [![MKV](docs/images/formats/vault-mkv.png)](docs/images/formats/vault-mkv.png)<br>MKV | [![WebM](docs/images/vault-webm.png)](docs/images/vault-webm.png)<br>WebM | [![AVI](docs/images/formats/vault-avi.png)](docs/images/formats/vault-avi.png)<br>AVI |
| [![OGV](docs/images/formats/vault-ogv.png)](docs/images/formats/vault-ogv.png)<br>OGV | [![MPEG](docs/images/formats/vault-mpeg.png)](docs/images/formats/vault-mpeg.png)<br>MPEG | |

As capturas mostram o ZUPT-GUI 5.2.12 com Qt 6.12 no GNU Guix, usando mídia
sintética. Para reproduzi-las, use `make vault-screenshots`.

**Documentos, áudio e texto.** O mesmo cofre abre páginas de PDF, toca áudio
e mostra documentos Office e textos como texto simples somente leitura, tudo
em memória:

![Galeria do cofre do ZUPT-GUI com PDF, Word, Excel, PowerPoint, texto, áudio, Office antigo, imagem e vídeo](docs/images/documents/vault-gallery.png)

| Documentos | | |
| --- | --- | --- |
| [![PDF](docs/images/documents/vault-pdf.png)](docs/images/documents/vault-pdf.png)<br>PDF | [![Word DOCX](docs/images/documents/vault-docx.png)](docs/images/documents/vault-docx.png)<br>Word DOCX | [![Excel XLSX](docs/images/documents/vault-xlsx.png)](docs/images/documents/vault-xlsx.png)<br>Excel XLSX |
| [![PowerPoint PPTX](docs/images/documents/vault-pptx.png)](docs/images/documents/vault-pptx.png)<br>PowerPoint PPTX | [![Word 97-2003 DOC](docs/images/documents/vault-doc.png)](docs/images/documents/vault-doc.png)<br>Word 97-2003 DOC | [![Excel 97-2003 XLS](docs/images/documents/vault-xls.png)](docs/images/documents/vault-xls.png)<br>Excel 97-2003 XLS |
| [![PowerPoint 97-2003 PPT](docs/images/documents/vault-ppt.png)](docs/images/documents/vault-ppt.png)<br>PowerPoint 97-2003 PPT | [![OpenDocument ODT](docs/images/documents/vault-odt.png)](docs/images/documents/vault-odt.png)<br>OpenDocument ODT | [![OpenDocument ODS](docs/images/documents/vault-ods.png)](docs/images/documents/vault-ods.png)<br>OpenDocument ODS |
| [![RTF](docs/images/documents/vault-rtf.png)](docs/images/documents/vault-rtf.png)<br>RTF | [![Texto UTF-8](docs/images/documents/vault-txt.png)](docs/images/documents/vault-txt.png)<br>Texto UTF-8 | [![Áudio (WAV)](docs/images/documents/vault-wav.png)](docs/images/documents/vault-wav.png)<br>Áudio (WAV) |

O próprio ZUPT interpreta os arquivos Office: nenhum conversor é executado e
nenhum arquivo temporário é gravado. Layout, imagens e fórmulas não são
reproduzidos. Use `make vault-document-screenshots` para reproduzir as capturas.

`make check-vault` valida a reprodução com mídia sintética, e
`make bench-gui` mede a resposta da janela, a galeria, a reprodução e o
bloqueio, verificando também se nomes ou senhas de teste aparecem nos
diagnósticos. Consulte o
[protocolo de medição](gui/README.md#benchmark-the-gui-and-check-vault-privacy).

### Interface web

O [ZUPT Web](https://zupt-web.securityops.co) oferece uma interface no
navegador. Os arquivos enviados são processados no servidor; use exemplos sem
dados sensíveis e mantenha dados confidenciais na CLI ou no aplicativo de
desktop local.

## Compilação a partir da fonte

Requisitos: Rust e Cargo 1.93 ou posterior, uma toolchain C para a ligação e
os testes de compatibilidade, GNU Make, Bash e Python 3. O aplicativo de
desktop exige também um compilador C++ e os arquivos de desenvolvimento do
Qt 6.

```sh
make -j2                          # CLI
make check                        # testes
make sdk                          # SDK com ABI C
make gui                          # aplicativo de desktop
ZUPT_BIN="$PWD/zupt" gui/zupt-gui
```

Esses comandos se aplicam ao Linux e ao macOS. Para o Windows nativo,
consulte as [instruções MSVC](INSTALL.md#native-windows-development-build).
Os artefatos ficam em `build/rust`; `RUST_TARGET_DIR` seleciona outro local.
Consulte os [requisitos de compilação](INSTALL.md#build-requirements).

### Verificação

- Desde a 5.2.11, a CLI, o SDK e a interface Qt são compilados somente a
  partir do Rust; a árvore não contém implementação em C.
- `make reference` baixa o executável 5.2.10 publicado, fixado por SHA-256,
  e `make test-rust-format` compara os arquivos com ele.
- `make test-jasmin` executa o gate formal Jasmin: verificações de segurança
  de memória e de tempo constante, provas em EasyCrypt de que cada rotina
  calcula a sua especificação (no AES, o AES-256 da FIPS 197 em modo CTR com
  contador big-endian de 64 bits) e a comparação byte a byte com o executável
  gerado.

O SDK do ZUPT e o
[libvuptsdk](https://git.securityops.co/cristiancmoises/libvuptsdk),
distribuído separadamente, são entregas distintas; testar um não valida o
outro.

## Documentação

| Tema | Documentos |
| --- | --- |
| Uso | [Guia de usuário](docs/GUIA_USUARIO.pt-BR.md) · [English user guide](docs/USER_GUIDE.md) |
| Desktop | [Guia da GUI](gui/README.md) · [Referência em português](DOCUMENTACAO.pt-BR.md) |
| Segurança | [Política de segurança](SECURITY.md) · [Modelo de ameaças](THREAT_MODEL.md) · [Guia de auditoria](AUDIT.md) |
| Releases | [Guia de distribuição](DISTRIBUTION.md) · [Changelog](CHANGELOG.md) |

| Versão do ZUPT | Codec VaptVupt integrado |
| --- | --- |
| 5.2.9 | 2.65.11 |
| 5.2.10 | 2.65.13 |
| 5.2.11 | 2.65.13 (porte em Rust) |
| 5.2.12 | 2.65.14 (Rust: codificador do codec 3.0.0, porte do decodificador do ZUPT) |

Repositórios: [GitHub](https://github.com/cristiancmoises/zupt) ·
[Security Ops](https://git.securityops.co/cristiancmoises/zupt) ·
[Security Ops Brasil](https://git.securityops.com.br/cristiancmoises/zupt) ·
[Codeberg](https://codeberg.org/berkeley/zupt)

## Segurança

Relate vulnerabilidades conforme o [SECURITY.md](SECURITY.md).

### Testes de segurança da 5.2.12

Estas verificações rodam em `make check`, `make check-gui` e
`make check-vault-documents`; o [relatório de auditoria](AUDIT.md) traz o
conjunto completo.

- **Cofre.** Uma senha ou chave de destinatário errada é recusada antes de
  qualquer nome de arquivo aparecer. O CLI autentica o catálogo e cada
  membro antes de enviar os bytes por um pipe privado. O teste nativo
  confirma que o diretório isolado contém apenas o arquivo e as chaves
  inalterados ao final, e que bloquear limpa o catálogo e todas as prévias.
- **Documentos não confiáveis.** Office, OpenDocument e RTF são lidos com
  limites fixos (64 MiB por arquivo, 48 MiB por entrada ZIP, 128 MiB
  descompactados no total, 4 MiB de texto). A saída DEFLATE precisa bater com
  o tamanho declarado, então uma bomba ZIP é recusada antes de crescer.
  Entidades DTD nunca são expandidas; arquivos cifrados, ZIP64 e protegidos
  por senha são recusados. Entradas DOCX, XLSX, PPTX, ODF, DOC, XLS e PPT
  truncadas e corrompidas são testadas contra pânico, e o leitor de arquivos
  compostos recusa cadeias de setores em laço.
- **Conteúdo.** Prévias de vídeo, áudio, PDF e texto exigem assinatura
  compatível ou UTF-8 válido; o texto aparece literalmente, sem caracteres de
  controle nem de inversão bidirecional. Buffers decifrados são zerados ao
  serem liberados.
- **Memória secreta.** O tamanho dos buffers seguros é validado antes da
  leitura da origem, e toda a alocação é apagada antes de desbloquear páginas
  com segredos. Negação e recuperação de bloqueio de página são testadas em
  todos os perfis do SDK.
- **Cadeia de suprimentos.** Cada crate Rust e aviso de patch incluídos são
  conferidos com o inventário, incluindo as integrações Jasmin em
  curve25519-dalek e ml-kem.
- **Chaves pós-quânticas.** Chaves novas usam ML-KEM-1024 (com X25519 no modo
  híbrido); chaves ML-KEM-768 antigas continuam abrindo arquivos existentes.

## Licença e contato

Copyright © 2025–2026 Cristian Cezar Moisés. O aplicativo e a GUI usam
[AGPL-3.0-or-later](LICENSE-AGPL-3.0); os arquivos identificados do codec usam
[GPL-3.0-or-later](LICENSE-GPL-3.0). As licenças e os avisos dos componentes
estão em [LICENSE](LICENSE), [NOTICE](NOTICE) e
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

**Contato oficial: [sac@securityops.co](mailto:sac@securityops.co).** Este é o
único e-mail oficial do projeto. `zupt@riseup.net` não tem relação com o ZUPT.
