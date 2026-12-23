# Guia de usuário do ZUPT

Este guia descreve os fluxos suportados da linha de comando e da interface
gráfica do ZUPT. Os exemplos usam diretórios descartáveis, deixam a etapa de
verificação explícita e mantêm senhas fora dos argumentos dos processos.

Entre em contato com o projeto somente por
[sac@securityops.co](mailto:sac@securityops.co). Para relatar vulnerabilidades,
siga a [política de segurança](../SECURITY.md).

Leia este guia em [inglês](USER_GUIDE.md).

## Conteúdo

- [Status da versão](#status-da-versão)
- [Instalar ou atualizar no openSUSE Tumbleweed](#instalação-no-opensuse-tumbleweed)
- [Compilar, instalar ou desinstalar a partir do código-fonte](#compilação-a-partir-do-código-fonte)
- [Criar, verificar e restaurar arquivos](#fluxo-da-linha-de-comando)
- [Recuperar arquivos legados confiáveis](#arquivos-legados-confiáveis-sem-ait)
- [Extrair bundles de software](#uso-de-bundles-zupt)
- [Usar a interface gráfica](#interface-gráfica)
- [Executar validações e relatar resultados](#validação-e-relatórios)
- [Reproduzir os testes de auditoria](#reproduzir-os-testes-de-auditoria)
- [Resolver problemas comuns](#solução-de-problemas)

Para consultar a estrutura dos pacotes e os requisitos de publicação, leia o
[guia de distribuição em inglês](../DISTRIBUTION.md). O [guia de auditoria](../AUDIT.md)
registra achados, hipóteses de análise e cobertura pendente.

## Status da versão

O ZUPT 5.2.12 está em testes. Os exemplos de download usam os pacotes
publicados da 5.2.11. Ambas as versões gravam arquivos sem criptografia no
formato 1.6 e arquivos criptografados no formato 1.7. Guarde um leitor
compatível e as chaves originais até restaurar uma cópia em um diretório
novo e comparar o conteúdo com os originais.

O SDK 5.2.12 verifica o tamanho do buffer seguro antes da cópia. O aplicativo
ainda precisa limpar suas próprias cópias e liberar o buffer após o uso.
O leitor de arquivos de desktop para Android aceita arquivos sem criptografia
ou protegidos por senha. Para arquivos criptografados com chaves de
destinatários, use o aplicativo de desktop.

A [página de releases](https://github.com/cristiancmoises/zupt/releases)
reúne tags assinadas, pacotes, notas e somas de verificação. Escolha o
pacote da sua plataforma e siga as [instruções de verificação](../INSTALL.md#5211-bundle-formats-and-verification).

O ZUPT Web está disponível em <https://zupt-web.securityops.co> para exemplos
descartáveis e sem dados sensíveis. É uma implantação separada, com versão,
limites e fronteira de confiança próprios.

## Instalação no openSUSE Tumbleweed

O ZUPT está disponível pelo projeto comunitário OBS
[`home:cabelo:innovators`](https://build.opensuse.org/project/show/home:cabelo:innovators).
Use a [página do pacote openSUSE](https://software.opensuse.org/package/zupt)
para selecionar a distribuição e a arquitetura corretas. No Tumbleweed,
revise o repositório e a chave de assinatura antes de habilitá-lo:

```sh
sudo zypper refresh
sudo zypper install zupt
zupt --version
```

Para atualizar um pacote já instalado:

```sh
sudo zypper refresh
sudo zypper update zupt
zupt --version
```

Revise a transação e mantenha as verificações de assinatura ativas. Esses
comandos atualizam o ZUPT; não fazem uma atualização de distribuição do
Tumbleweed. O pacote é mantido downstream pela comunidade openSUSE; agradeço
ao [Cabelo](https://build.opensuse.org/users/cabelo) por essa manutenção.

## Compilação a partir do código-fonte

Esta árvore de desenvolvimento usa Rust por padrão no Linux. Requer Rust e
Cargo 1.93 ou posterior, toolchain C, GNU Make, Bash, Python 3 e bibliotecas C
com suporte a threads. Cargo usa fontes incluídas com `--locked --offline`.
O suporte Rust para Windows/macOS e as verificações restantes de lançamento
não estão completos. Tags publicadas mantêm seus próprios requisitos.
Escolha uma tag assinada na [página de releases](https://github.com/cristiancmoises/zupt/releases).
Substitua `PUBLISHED_TAG` pela tag exata e verifique a assinatura com a chave
confirmada por uma fonte independente, conforme [INSTALL.md](../INSTALL.md):

```sh
git clone https://github.com/cristiancmoises/zupt.git
cd zupt
git fetch origin tag PUBLISHED_TAG
git verify-tag PUBLISHED_TAG
git switch --detach PUBLISHED_TAG
git rev-parse HEAD
```

Compile a revisão selecionada:

```sh
make clean
make -j"$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)" \

make check
```

Nesta árvore, `make sdk` compila a biblioteca Rust com ABI C e
Desde a 5.2.11 a árvore não contém implementação em C; `make reference` baixa
o executável 5.2.10 publicado, fixado por SHA-256, e `make test-rust-format`
compara os arquivos com ele.
Seus provedores externos opcionais SDK/PQBOX devem ser fornecidos pelo sistema.
A interface Rust/Qt continua usando a CLI selecionada.

Para instalar em um diretório de staging:

```sh
stage=$(mktemp -d)
make install DESTDIR="$stage" PREFIX=/usr INSTALL_LEGACY_ALIAS=0
find "$stage" -type f -o -type l | sort
```

O prefixo padrão de instalação é `/usr/local`. Para instalação local, use
`sudo make install PREFIX=/usr/local INSTALL_LEGACY_ALIAS=0`. Na remoção,
mantenha as mesmas variáveis de caminhos:

```sh
sudo make uninstall PREFIX=/usr/local INSTALL_LEGACY_ALIAS=0
```

Empacotadores podem definir `CC`, `CPPFLAGS`, `CFLAGS`, `LDFLAGS`, `LDLIBS`,
`AR`, `RANLIB`, `STRIP`, `DESTDIR`, `PREFIX`, `BINDIR`, `LIBDIR`, `INCLUDEDIR`
e `MANDIR`. `INSTALL_LEGACY_ALIAS=1` acrescenta o comando de compatibilidade
`vaptvupt` e sua página de manual; o padrão é 0. Os pacotes devem manter 0
até verificar propriedade e conflitos desse nome.

## Fluxo da linha de comando

Crie, inspecione, verifique e restaure um arquivo em um diretório novo:

```sh
mkdir -p demo/input demo/restored
printf '%s\n' 'dados de exemplo' > demo/input/leia.txt
zupt compress demo/backup.zupt demo/input
zupt list demo/backup.zupt
zupt test demo/backup.zupt
zupt extract -o demo/restored demo/backup.zupt
cmp demo/input/leia.txt demo/restored/demo/input/leia.txt
```

A extração preserva o caminho arquivado `demo/input` dentro do diretório de destino.
Para usar uma única thread na extração, acrescente `-t 1` a `zupt extract`. Execute `zupt test` sem essa opção.

Use `zupt --help` e `man zupt` para consultar todas as opções. Mantenha
senhas fora do histórico e da lista de processos:

```sh
zupt compress --password-prompt demo/criptografado.zupt demo/input
umask 077
printf '%s\n' 'senha-de-exemplo' > demo/password.txt
zupt compress --pass-file demo/password.txt demo/criptografado.zupt demo/input
rm -f demo/password.txt
```

Prefira o terminal interativo ou um arquivo de modo 0600. Nunca coloque
segredos reais em exemplos, logs de CI ou uploads web.

Arquivos criptografados autenticam metadados e blocos com HMAC-SHA256. O modo
`--pq` combina ML-KEM-1024 e X25519 com novas chaves; `--pq-only` usa somente
ML-KEM-1024. Chaves antigas selecionam o perfil ML-KEM-768 legado. Os novos
arquivos exigem o leitor atualizado. Consulte [formato PQ e migração](../THREAT_MODEL.md#current-rust-native-pq-profile).
Use `keygen --ml-kem-768` apenas quando precisar de leitores antigos.
Arquivos sem criptografia oferecem detecção de corrupção, não sigilo nem
autenticação.

## Arquivos legados confiáveis sem AIT

`extract`, `list`, `test` e `disk restore` exigem um trailer de integridade
válido por padrão, sem confiar nos flags do cabeçalho para decidir se é
necessário autenticar. Isso impede remover o trailer e limpar um flag de
criptografia não autenticado para reduzir silenciosamente os checks dos
metadados. `--allow-legacy-no-ait` é aceito somente nesses quatro comandos,
apenas para recuperar um arquivo antigo, conhecido e confiável, criado antes
da introdução do AIT. Não use a opção com entrada não confiável ou gravável
por um atacante. Verifique os dados recuperados e migre-os para um arquivo
criado com uma versão oficial atual. Compressão e backup de disco nunca
criam um arquivo sem AIT.

`info` mostra metadados de framing não autenticados, sem validar AIT nem
conteúdo. Seu status de sucesso não é um resultado de integridade.

Essa exceção é separada da compatibilidade do índice de disco da v5.2.1.
Arquivos de disco publicados dessa versão normalmente têm AIT. O escopo
restrito testado inclui o fixture de 718 bytes, criptografado por senha e
deduplicado, com sequência DATA/DATA/REF/DATA. Ele está registrado como texto
hexadecimal auditável, com procedência e SHA-256, e usa índice legado de
largura fixa e AAD linear. O leitor lista, testa, extrai e restaura seus bytes
exatamente. O gate Linux completo histórico passou em `ff99770`. Isso não
cobre todas as combinações históricas nem estabelece que um leitor antigo
suporte novas codificações controladas por flags.

## Uso de bundles `.zupt`

Os bundles de release usam o contêiner próprio `.zupt`. Eles não são tarballs
e devem ser verificados antes da extração:

```sh
zupt test zupt-5.2.11-linux-x86_64.zupt
mkdir -p linux-check
zupt extract -o linux-check zupt-5.2.11-linux-x86_64.zupt
chmod u+x linux-check/zupt-5.2.11-linux-x86_64/zupt
linux-check/zupt-5.2.11-linux-x86_64/zupt --version
```

A extração restaura conteúdos, não modos executáveis. Aplique `chmod u+x`
somente a executáveis já verificados. Para um bundle de fonte, inspecione a
árvore antes de compilar:

```sh
zupt test zupt-5.2.11-source.zupt
zupt extract -o source-check zupt-5.2.11-source.zupt
find source-check -maxdepth 2 -type f -print | sort
```

Antes de compilar e executar os testes dessa fonte extraída, entre na árvore
verificada e restaure somente a permissão exigida pelo checker:

```sh
cd source-check/zupt-5.2.11-source
chmod u+x scripts/check-source-only.sh
```

Depois siga as [instruções de compilação](#compilação-a-partir-do-código-fonte).
Não torne toda a árvore extraída executável. Um checkout Git preserva os modos
executáveis registrados.

Não renomeie um tar arbitrário para `.zupt` e não trate um protótipo local como
release oficial. Checksums e assinaturas pertencem ao artefato publicado exato.

Para conferir um bundle local de fonte, prepare primeiro um diretório revisado
`staged-source` contendo somente os arquivos regulares pretendidos. Mantenha
metadados Git, credenciais, saídas de build e o arquivo de saída fora desse
diretório. Use um novo destino de extração:

```sh
zupt compress --vv -l 9 -t 1 source-validation.zupt staged-source
zupt info source-validation.zupt
zupt test source-validation.zupt
zupt extract -t 1 -o source-restored source-validation.zupt
diff -r staged-source source-restored/staged-source
```

Confirme que `info` informa `Encrypted: no`; `test` não aceita `-t`.
A comparação verifica conteúdos, não permissões executáveis. Restaure somente
modos conhecidos e verificados da fonte antes de executar helpers de build.
## Interface gráfica

### Cofre de mídia

Use a CLI e a GUI da mesma versão 5.2.12. Arraste o arquivo `.zupt`
criptografado para a janela ou escolha-o na aba **Extract**. Informe a senha
ou escolha a chave privada correspondente e deixe **PQ mode** em
**Auto-detect**. Clique em **Open vault**. A pasta de destino serve apenas
para a extração.

A CLI autentica o catálogo antes de mostrar nomes. Clique em uma miniatura
para abrir o arquivo verificado. Use **Previous** e **Next** para navegar e
**Gallery** para voltar. **Lock vault**, Esc, minimizar ou fechar a janela
encerra a sessão. O limite da sessão é de duas horas. Para conferir o
arquivo inteiro, inclusive itens que você não abriu, use a aba **Verify**.

As capturas mostram o cofre com mídia sintética. O README do projeto mostra
todos os formatos suportados.

[![Galeria aberta no ZUPT-GUI com arquivos sintéticos](images/vault-gallery.png)](images/vault-gallery.png)

[![Vídeo MP4 em reprodução na interface do cofre](images/vault-mp4.png)](images/vault-mp4.png)

| Mídia | Suporte |
| --- | --- |
| Imagens | JPEG, PNG, BMP, GIF e WebP. As animações GIF e WebP dependem dos plugins de imagem do Qt. |
| Vídeos | MP4, MOV, M4V, WebM, MKV, AVI, OGV e MPEG com assinaturas de contêiner compatíveis e codecs instalados. Use Play, Pause, Mute e a barra de posição quando o vídeo permitir. |
| Demais arquivos | Nome e tamanho. Para usar outro aplicativo, faça a extração normal. |

Arquivos de áudio (MP3, M4A, AAC, FLAC, WAV, OGG, OGA e Opus) usam os
controles do Qt Multimedia e os codecs instalados. PDFs exigem Qt PDF na
compilação; navegue com **Previous page** e **Next page**. TXT, TEXT, MD,
LOG, CSV, TSV, JSON, XML, YAML, YML, TOML, INI, CONF, CFG e SRT aparecem
como texto UTF-8 somente leitura, com limite de 4 MiB. A marcação aparece
literalmente; textos com outra codificação ou bytes NUL são rejeitados.

Documentos Office são lidos em memória como texto simples, sem arquivo
temporário nem conversor externo: Word (DOCX, DOCM, DOTX, DOC, DOT), Excel
(XLSX, XLSM, XLTX, XLS, XLT), PowerPoint (PPTX, PPTM, PPSX, POTX, PPT, PPS,
POT), OpenDocument (ODT, ODS, ODP e modelos) e RTF, até 64 MiB, com o texto exibido limitado a 4 MiB. Planilhas
mostram cada aba como `=== Nome ===` com células separadas por tabulação,
apresentações mostram os slides na ordem da apresentação e as tabelas mantêm
as linhas. Layout, imagens, gráficos, fórmulas, formatos de número e de data,
cabeçalhos, rodapés, comentários e notas do apresentador não aparecem; por
isso as datas de uma planilha surgem como o número de série armazenado.
Arquivos protegidos por senha, danificados ou que excedam os limites de
segurança são recusados com uma mensagem. O formato é detectado pelo conteúdo,
então um RTF ou OOXML salvo como `.doc` também abre. Nos formatos binários
antigos só o texto principal aparece: Word sem cabeçalhos, rodapés, notas e
comentários; Excel 97-2003 (BIFF8) sem estilos; PowerPoint com o texto dos
slides, sem mestres nem notas. Arquivos do Excel 5/95, protegidos por senha
e `.xls` que na verdade são HTML ou texto simples são recusados.

**Gestão de arquivos.** Com o cofre aberto, **Manage…** lista e filtra os
arquivos do cofre (até 200 correspondências exibidas por vez) para você
selecionar qualquer item — mesmo sem abrir prévia — e renomear, duplicar,
apagar ou copiar para uma pasta, além de adicionar arquivos ou pastas inteiras.
Na aba **Folders**, você também pode selecionar pastas inteiras para renomear,
duplicar ou apagar de uma vez.
Renomear e duplicar aceitam um caminho como `relatorios/2026/resumo.txt`.
Renomeações, duplicações, exclusões e adições entram em **Pending changes**;
nada é gravado até você escolher **Save new archive**. O resultado é sempre um
arquivo novo: o original nunca é modificado nem substituído, e um arquivo
existente nunca é sobrescrito.

O CLI não edita um arquivo no lugar. Por isso, ao salvar, a GUI extrai o
arquivo para uma pasta temporária privada (modo 0700), aplica as mudanças
nela, comprime o resultado com a mesma senha ou chave, testa, extrai de novo
e compara cada byte com os arquivos editados. Só então o arquivo novo aparece
com o nome final; em caso de falha ou cancelamento nada permanece. O texto
claro temporário fica no diretório de execução do usuário quando há espaço
(normalmente em memória). Caso contrário, a janela pergunta antes de gravá-lo
ao lado do arquivo novo e avisa que dados apagados podem continuar
recuperáveis em alguns armazenamentos. É preciso ter espaço livre para duas
vezes o conteúdo extraído.

O padrão do ZUPT é ML-KEM-1024: chaves novas sempre o usam. Um arquivo
aberto com uma chave antiga ML-KEM-768 continua editável e, por padrão, o
arquivo novo mantém essa chave e o perfil ML-KEM-768. A janela avisa e
recomenda escolher uma nova chave privada ML-KEM-1024 (gerada na aba Keys):
o arquivo novo passa a ser cifrado para ela e é testado e comparado com ela
antes de ser salvo. Uma chave antiga nunca é aceita como essa chave nova.

O arquivo novo usa a compressão padrão; codec, nível e opções originais não
são herdados. As listagens não mostram datas nem permissões e a extração
desta versão grava os arquivos com a hora atual e permissões privadas, então
datas e modos não são preservados. Arquivos com senha pedem a senha de novo.
Links não podem ser guardados, pastas vazias não são mantidas, e **Copy file
out** trata qualquer arquivo de 0 bytes até 512 MiB (inclusive arquivos sem
prévia e vazios); use **Extract** para os maiores.

Cada página exibe até 12 itens. Imagens acima de 16 MiB aparecem sem
miniatura automática. A visualização individual aceita até 512 MiB por
arquivo. Os itens maiores continuam listados. As imagens podem ter até
32 milhões de pixels e 16.384 pixels por lado. O cofre aceita até 50 mil
itens. O modo sólido exige a leitura de todo o fluxo a cada solicitação
e admite até 4 GiB de dados descompactados. Para galerias, prefira a
compactação comum com o modo sólido desativado. Use os fluxos normais
de restauração e extração para imagens de disco e arquivos sem criptografia.

Os dados ficam em memória durante a visualização. Use um computador de
confiança e bloqueie o cofre ao se afastar. [Limites de privacidade](../SECURITY.md#desktop-media-vault)

### Instalação da interface

A interface gráfica Rust/Qt executa a CLI local. Instale Rust 1.93 ou
posterior, um compilador C++ e os arquivos de desenvolvimento do Qt 6 com
Quick Controls, Dialogs e Layouts. No checkout:

```sh
make gui
ZUPT_BIN="$PWD/zupt" gui/zupt-gui
```

A GUI não ignora as verificações da CLI. Use um diretório novo para cada
restauração, revise o arquivo e o destino e confirme o resultado com `zupt test`
ou comparação byte a byte.

Os logs das operações mostram a saída da CLI e os nomes de arquivos como
texto simples. Tags como `<b>` e entidades como `&amp;` permanecem literais;
não devem alterar a aparência ou o significado de um diagnóstico. Novas
entradas não devem interromper a seleção ou a leitura de mensagens anteriores.

Caracteres UTF-8 podem atravessar leituras do pipe da CLI. O worker mantém o
estado de decodificação dentro de cada operação e o finaliza no EOF normal.
Sequências inválidas ou incompletas usam caracteres de substituição sem
reprovar o trabalho; isso altera somente a exibição, não nomes ou bytes
armazenados no arquivo.

Para testar o checkout atual em vez de uma CLI antiga instalada, compile-o e
execute a suíte de fluxos da GUI com a CLI recém-compilada:

```sh
make
env ZUPT_BIN="$PWD/zupt" QT_QPA_PLATFORM=offscreen make check-gui
```

Para o instalador da GUI a partir das fontes, prepare um staging temporário
em vez de alterar o host. No Bash, use `stage=$(mktemp -d)`; no fish, use
`set -l stage (mktemp -d)`. Depois execute:

```sh
bash gui/install.sh --destdir "$stage" --prefix /usr
cmp docs/USER_GUIDE.md "$stage/usr/share/doc/zupt-gui/docs/USER_GUIDE.md"
cmp docs/GUIA_USUARIO.pt-BR.md "$stage/usr/share/doc/zupt-gui/docs/GUIA_USUARIO.pt-BR.md"
bash tests/test_packaging_syntax.sh
```

O instalador inclui os dois guias e as páginas SECURITY, DISTRIBUTION, AUDIT,
INSTALL e THREAT_MODEL referenciadas por eles. A regressão exige bytes
instalados, modo 0644, diretório de dados personalizado e rejeição de guias
ausentes antes de criar a saída da instalação. O build DEB da GUI usa esse
instalador, mas esses checks de staging não compilam nem validam o DEB. Outros
helpers nativos têm gates separados de conteúdo e execução. Referências a
headers e scripts de teste precisam do checkout.

Os bundles Windows e os dois locais de documentação do DMG macOS incluem os
dois guias e SECURITY, DISTRIBUTION, AUDIT, INSTALL e THREAT_MODEL. Depois de
extrair o bundle Windows ou montar o DMG somente de leitura, compare essa
árvore privada e sem alterações concorrentes com o checkout exato de suas fontes:

```sh
make -j1 test-installed-docs
python3 -B scripts/check-installed-docs.py . /path/to/windows-extraction windows
python3 -B scripts/check-installed-docs.py . /path/to/read-only-dmg macos
```

O checker apenas lê arquivos; não extrai nem monta pacotes. Ele confere a versão
do diretório Windows e as duas versões do `Info.plist` macOS com o header das
fontes. Documentos POSIX precisam do modo 0644. Arquivos nativos do Windows NT
normalmente informam 0666; esse perfil não comprova a correção das ACLs. A suíte
Linux anterior de `7fe4eb5` coleta 30 casos: 29 passam e um caso de junction
nativa do NT é pulado. A suíte ampliada da árvore de trabalho define 32 casos,
incluindo duas regressões de staging do instalador da GUI. Antes desta
atualização da documentação, sua execução Linux local passa em 31 casos e pula o
caso de junction nativa do NT. Os seis controles anteriores das receitas
Windows/macOS passam sem executar a CLI de exemplo. Execute o CI nativo
Windows/macOS dos pacotes para cada revisão alterada; os pacotes anteriores de
`b25a486` não cobrem essas mudanças.

O CI nativo Windows de `3e50a65` registra 12 subfalhas do fixture de permissões:
o checker aceita arquivos após o fixture solicitar o modo 0600, embora o
perfil exija 0644. Isso sugere uma diferença na capacidade de alterar permissões;
o log bruto não informa o modo observado. Os controles somente de leitura com
0444 são rejeitados como esperado. A execução falha não qualifica os pacotes
nem estabelece falha do codec ou da criptografia; repita os checks nativos
após corrigir o fixture. A correção local testa a rejeição de arquivos somente
de leitura separadamente. O teste de permissões exclusivas ao proprietário é
pulado explicitamente se o sistema não materializar 0600; os critérios do
checker continuam iguais.

A interface portátil tem um alvo separado de regressão do empacotamento;
ele usa arquivos `.zupt` reais e não precisa de Qt:

```sh
make test-portable-gui
```

Para ensaiar o pacote local, use um diretório de saída novo. No Bash, execute
`release_dir=$(mktemp -d)`; no fish, use `set -l release_dir (mktemp -d)`.
Em seguida, execute esta linha inteira em qualquer um dos dois shells:

```sh
env ZUPT_BIN="$PWD/zupt" DIST_DIR="$release_dir" bash packaging/build-portable-gui.sh
```

O helper confere a CLI correspondente, solicita VaptVupt nível 9 sem
criptografia, testa o contêiner e confere todos os membros com o inventário de dependências travadas, fontes e documentação. Os
dois guias ficam sob `docs/`; SECURITY, DISTRIBUTION, AUDIT, INSTALL e
THREAT_MODEL ficam na raiz do pacote. Ele examina as duas árvores de fontes e
compara todos os bytes extraídos. Ele grava o `.zupt`, seu arquivo SHA-256 e um
diretório `.extracted`. Recusa destinos já existentes. Uma falha na publicação
local pode deixar saídas parciais verificadas para inspeção; o helper não apaga
caminhos finais que outro processo possa ter substituído. Esse ensaio não é uma
release assinada nem aprovação de pacote nativo. Rust 1.93+, Qt 6 e a CLI testada
separadamente continuam sendo dependências externas. Execute o launcher extraído
por `bash`, sem presumir que a extração restaurou permissões executáveis. Links
para headers e scripts de teste ainda exigem o checkout; esse pacote não é uma
cópia offline completa da documentação do repositório.

Os testes do pacote portátil verificam conteúdo, checksums, bytes extraídos e
tratamento de falhas. Usam operações reais da CLI, mas não executam o Qt:

```sh
make -j2 CC=gcc test-portable-gui
make audit-licenses
```

Execute `check-gui` separadamente com uma biblioteca Qt compatível e valide os
pacotes instalados em sua plataforma de destino.

<!-- Stable fragment links from earlier editions. -->
<a id="manuseio-de-arquivos-nos-fixtures-de-teste"></a>
<a id="supervisão-portátil-dos-checks-e-cobertura-de-ferramentas"></a>
<a id="reprodução-dos-checks-do-analisador-estático"></a>
<a id="evidência-formal-atual-conferida-em-2026-11-12"></a>
<a id="checks-locais-anteriores-ao-commit-2026-10-28"></a>
<a id="limites-ans-com-saída-de-tamanho-exato"></a>
<a id="validação-anterior-com-gcc-e-gui-2026-10-23"></a>
<a id="repetição-formal-mantida-anterior-2026-10-21"></a>
<a id="validação-das-frequências-ans"></a>
<a id="prova-limitada-do-logaritmo-ans"></a>
<a id="limites-das-entradas-da-tabela-ans"></a>
<a id="regressão-do-gate-de-credenciais-do-ci"></a>
<a id="verificação-da-documentação-dos-pacotes-nativos"></a>
<a id="metadados-do-spec-rpm"></a>
<a id="regressões-de-falhas-nas-ferramentas-de-empacotamento"></a>
<a id="testes-da-abi-de-capacidade-de-disco-no-linux"></a>
<a id="testes-de-capacidade-para-saída-de-arquivos"></a>
<a id="testes-do-fixture-de-disco-legado"></a>
<a id="supervisão-do-teste-de-folga-do-decoder"></a>
<a id="supervisão-da-verificação-de-símbolos-sdk"></a>
<a id="supervisão-dos-testes-de-tamanho-exato-e-bcj"></a>
<a id="falhas-de-alocação-nos-workers-e-preservação-do-arquivo"></a>
<a id="controles-do-gate-de-análise-estática"></a>
<a id="testes-de-callbacks-do-sdk"></a>
<a id="testes-de-leitura-de-chaves-nativas"></a>
<a id="controles-de-senha-e-integridade-da-suíte-multithread"></a>
<a id="verificações-do-executável-instalado"></a>
<a id="verificações-da-gui-durante-o-build-guix"></a>
<a id="fallback-pyqt6-e-ciclo-de-vida-dos-objetos-nativos"></a>
<a id="falhas-nas-consultas-da-gui"></a>
<a id="build-dos-harnesses-de-fuzzing-e-validação-da-semente"></a>
<a id="verificações-do-codec-e-da-criptografia"></a>
<a id="limites-diretos-da-recarga"></a>
<a id="consumo-do-leitor-ans-e-check-wp-condicional"></a>
<a id="reproduzir-os-testes-focados-ans-com-sanitizadores"></a>
<a id="limites-do-logaritmo-ans"></a>
<a id="aes-vetores-conhecidos-e-gate-eva"></a>
<a id="reproduzir-os-smoke-tests-da-cli-com-sanitizadores"></a>
<a id="perfis-opcionais-de-integração-e-assembly"></a>
<a id="runtime-com-jasmin-e-suíte-da-fonte-atual"></a>
<a id="análise-wp-focada-no-escalonamento-de-chaves-aes"></a>
<a id="checks-wp-dos-laços-de-bloco-aes-portátil"></a>
<a id="falha-anterior-de-recursos-na-cobertura-contínua"></a>


## Validação e relatórios

Consulte [AUDIT.md](../AUDIT.md) para a matriz de testes mantida, os requisitos,
as evidências registradas e os limites de garantia. Execute os testes na revisão
exata em análise e registre comandos, versões das ferramentas, status de saída
e diagnósticos. Um `SKIP` opcional ou de plataforma indica cobertura não testada.

### Reproduzir os testes de auditoria

Verifique fontes e licenças antes de compilar; depois execute a suíte normal:

```sh
bash scripts/check-source-only.sh --tree .
make audit-licenses
make check
make test-all
```

Em um checkout Git, execute também `make source-audit` para verificar o índice
e o arquivo da revisão. Fontes extraídas usam o modo independente `--tree .`
mostrado acima.

`test-all` inclui um teste limitado de mutação dos leitores de arquivos. Use
uma cópia limpa para cada configuração de toolchain. O scanner de fontes
rejeita binários gerados: repita a análise em outra cópia limpa, sem tratar os
resultados do build como código-fonte.

A validação de release também executa `make test-jasmin`: as verificações
Jasmin de segurança e de tempo constante das rotinas que o Rust usa em x86-64
Linux, as provas em EasyCrypt (`jasmin/proofs`) de que essas rotinas calculam
as suas especificações e a comparação byte a byte com o executável gerado. As versões até a
5.2.10 também passavam pelo Frama-C sobre o C; a 5.2.11 não contém C. Os alvos `check` e `test-all` não substituem a comparação diferencial
com o executável 5.2.10 nem a validação dos pacotes nativos.

### Verificações opcionais do varint Rust

A crate `rust/varint` implementa os inteiros canônicos sem sinal em base 128,
com `no_std`, e é usada pela CLI/SDK Rust. Essas verificações escalares não
validam arquivos completos. Com Rust/Cargo 1.93 ou posterior, rustfmt e Clippy
instalados, execute:

```sh
make test-rust-varint
make audit-rust-varint
```

O alvo executa os testes debug e release com resolução offline e locked. A
compatibilidade no nível de arquivo é coberta pela comparação diferencial com o
executável 5.2.10. Consulte o [escopo e os comandos Rust](../AUDIT.md#rust-varint)
para os requisitos e as verificações que ficam fora desse perfil.

## Solução de problemas

- `zupt: command not found`: confira o `PATH` ou use o caminho do staging
  produzido por `make install DESTDIR=...`.
- Erro de senha: repita no terminal ou use arquivo 0600; não acrescente a senha
  aos argumentos.
- `zupt test` falhou: preserve o arquivo e o log originais e restaure de uma
  cópia conhecida. Não desative a integridade para um novo backup.
- Erro ao iniciar a GUI: confirme o runtime Qt 6, seus módulos QML e
  `ZUPT_BIN`; execute a CLI diretamente para separar problema da GUI de
  problema do arquivo.
- Erro de dependência ou assinatura no openSUSE: atualize os metadados e revise
  o fornecedor habilitado. Não desative assinaturas nem force a troca.

Para reportar vulnerabilidades, siga [SECURITY.md](../SECURITY.md) e não inclua
conteúdo de backups, chaves, senhas ou dados privados de workloads.
