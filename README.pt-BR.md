<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# ZUPT

<img src="gui/assets/zupt-wordmark.png" alt="ZUPT — Compress &amp; Protect" width="320">

[English](README.md) | [Português do Brasil](README.pt-BR.md)

O ZUPT é um arquivador de backups com compressão VaptVupt e
criptografia autenticada opcional. Reúne arquivos e diretórios em contêineres
`.zupt`, oferece processamento com múltiplas threads e conta com uma interface
de desktop em Rust/Qt.

**A versão 5.2.12 está em testes.** Ela reforça o tratamento de segredos
no SDK Rust e inclui o leitor de arquivos de desktop para Android. Os arquivos
e as chaves existentes dispensam conversão. Consulte as [mudanças](CHANGELOG.md)
e os [critérios de validação](REGRESSION.md) antes de testar esta versão.

A janela do ZUPT-GUI recupera as abas escuras e o sublinhado ciano da
5.2.10. O cabeçalho usa a logo completa ZUPT “Compress & Protect”.
A barra inferior indica se a CLI está disponível.

**Cofre de mídia na 5.2.12.** Em **Extract**, escolha um `.zupt` criptografado,
informe a senha ou selecione a chave privada correspondente e clique em
**Open vault**. Navegue por fotos, GIFs e WebPs animados e assista a vídeos
na própria janela. **Lock vault** encerra a sessão.
[Formatos, limites de memória e requisitos do Qt](docs/GUIA_USUARIO.pt-BR.md#cofre-de-mídia)

![Galeria do cofre do ZUPT-GUI com dez miniaturas de imagens e dois vídeos](docs/images/vault-gallery.png)

Veja as capturas de [GIF](docs/images/vault-gif.png),
[WebP animado](docs/images/vault-webp.png), [MP4](docs/images/vault-mp4.png)
e [WebM](docs/images/vault-webm.png). As capturas usam mídia sintética e mostram
o cofre antes da restauração do tema clássico.

Para validar o cofre com mídia sintética, execute `make check-vault`. O
comando `make bench-gui` mede a resposta da janela, a abertura da galeria,
a reprodução e o bloqueio. Também verifica se aparecem nomes ou senhas de
teste nos diagnósticos. Consulte o [protocolo de medição](gui/README.md#benchmark-the-gui-and-check-vault-privacy).

**Versão publicada: ZUPT 5.2.11.** A ferramenta de linha de comando, o SDK
com ABI C e a interface de desktop em Qt são implementados em Rust. A tag
de lançamento e esta branch de manutenção podem diferir; use a tag assinada
para reproduzir os pacotes publicados. O SDK do ZUPT e o
[libvuptsdk](https://git.securityops.co/cristiancmoises/libvuptsdk),
distribuído separadamente, são entregas distintas. Testar um não valida o outro.

[Downloads](https://github.com/cristiancmoises/zupt/releases/tag/v5.2.11) ·
[Instalação](INSTALL.md) · [Guia de usuário](docs/GUIA_USUARIO.pt-BR.md) ·
[Site](https://zupt.securityops.co)

Novas chaves nativas usam ML-KEM-1024, combinado com X25519 no modo
recomendado `--pq`. Chaves e arquivos ML-KEM-768 continuam legíveis; arquivos
criptografados com uma chave antiga mantêm seu perfil antigo. Novas chaves e
arquivos exigem o leitor atualizado. Consulte o [perfil PQ versionado](THREAT_MODEL.md#current-rust-native-pq-profile)
para migração, compatibilidade e limites de validação.

**Compatibilidade dos backups.** Arquivos sem criptografia continuam no
formato 1.6. Novos arquivos criptografados usam o formato 1.7 e exigem o
ZUPT 5.2.11 ou um leitor mais recente compatível. O ZUPT 5.2.11 restaura
backups criptografados antigos; confira a restauração com suas chaves
existentes antes de desativar uma instalação anterior.

## Instalação

Baixe os bundles da CLI, da interface gráfica e os pacotes nativos na
[página de releases](https://github.com/cristiancmoises/zupt/releases/tag/v5.2.11).
Consulte [INSTALL.md](INSTALL.md) para requisitos de cada plataforma,
verificação das somas de integridade e instruções de instalação.
Verifique a assinatura destacada de `SHA256SUMS` e depois confira o pacote
baixado. A CI da tag testou a instalação do DMG no macOS, mas o download
público para macOS arm64 é um bundle portátil `.zupt`.


- **openSUSE Tumbleweed:** os pacotes comunitários são mantidos no
  [OBS `home:cabelo:innovators`](https://build.opensuse.org/project/show/home:cabelo:innovators);
  consulte a [página do pacote](https://software.opensuse.org/package/zupt).
- **GNU Guix:** o
  [canal personalizado Security Ops](https://git.securityops.com.br/cristiancmoises/securityops-channel)
  contém definições de pacotes e instruções de configuração do canal.
- **Outras plataformas:** use os downloads ou compile a partir da fonte abaixo.

Agradecemos a Alessandro de Oliveira Faria
([Cabelo](https://build.opensuse.org/users/cabelo)) pela ajuda na manutenção do
pacote comunitário para openSUSE.

## Linha de comando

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
[guia de usuário](docs/GUIA_USUARIO.pt-BR.md) para arquivos de senha, criptografia
pós-quântica e outras opções.

## Interface de desktop

A interface deste checkout usa Rust e Qt Quick. Instale Rust 1.93 ou
posterior, um compilador C++ e os arquivos de desenvolvimento do Qt 6.
Compile e abra a interface com:

```sh
make gui
ZUPT_BIN="$PWD/zupt" gui/zupt-gui
```

Consulte o [guia da GUI](gui/README.md) para configuração e uso no desktop.

## Interface web

Acesse o [ZUPT Web](https://zupt-web.securityops.co) para experimentar a
interface no navegador. Os arquivos enviados são processados no servidor.
Use exemplos sem dados sensíveis; para dados confidenciais, use a CLI ou
a interface de desktop local.

## Compilação a partir da fonte

Nesta árvore, use Rust e Cargo 1.93 ou posterior, uma toolchain C para a
ligação e os testes de compatibilidade, GNU Make, Bash e Python 3. As dependências
são distribuídas como código-fonte; Cargo usa `--locked --offline`.

```sh
make -j2
make check
make sdk
```

Esses comandos Make se aplicam ao Linux e ao macOS. Para o Windows nativo,
consulte as [instruções MSVC](INSTALL.md#native-windows-development-build).
Os artefatos ficam em `build/rust`; `RUST_TARGET_DIR` seleciona outro local.
Desde a 5.2.11, a CLI, a SDK e a interface Qt são compiladas somente a partir
do Rust; a árvore não contém implementação em C. `make reference` baixa o
executável 5.2.10 publicado, fixado por SHA-256, e `make test-rust-format`
compara os arquivos com ele. Em x86-64 Linux o Rust usa o assembly verificado
pelo Jasmin em `jasmin/` para comparar MACs, AES-256-CTR, a seleção da
rejeição implícita do ML-KEM e a troca condicional do X25519. `make test-jasmin`
executa o gate formal Jasmin: verificações de segurança de memória e de tempo
constante, provas em EasyCrypt de que cada rotina calcula a sua especificação
(no AES, o AES-256 da FIPS 197 em modo CTR com contador big-endian de 64 bits)
e a comparação byte a byte com o executável gerado.

Consulte os [requisitos de compilação](INSTALL.md#build-requirements).

## Documentação

- [Guia de usuário em português](docs/GUIA_USUARIO.pt-BR.md) e [English user guide](docs/USER_GUIDE.md).
- [Guia da GUI](gui/README.md) e [referência em português](DOCUMENTACAO.pt-BR.md).
- [Política de segurança](SECURITY.md), [modelo de ameaças](THREAT_MODEL.md) e [guia de auditoria](AUDIT.md).
- [Guia de distribuição](DISTRIBUTION.md) e [changelog](CHANGELOG.md).

| Versão do ZUPT | Codec VaptVupt integrado |
| --- | --- |
| 5.2.9 | 2.65.11 |
| 5.2.10 | 2.65.13 |
| 5.2.11 | 2.65.13 (porte em Rust) |

Fontes: [GitHub](https://github.com/cristiancmoises/zupt),
[Security Ops](https://git.securityops.co/cristiancmoises/zupt),
[Security Ops Brasil](https://git.securityops.com.br/cristiancmoises/zupt) e
[Codeberg](https://codeberg.org/berkeley/zupt).

## Licença e contato

Copyright © 2025–2026 Cristian Cezar Moisés. O aplicativo e a GUI usam
[AGPL-3.0-or-later](LICENSE-AGPL-3.0); os arquivos identificados do codec usam
[GPL-3.0-or-later](LICENSE-GPL-3.0). As licenças e os avisos dos componentes estão
em [LICENSE](LICENSE), [NOTICE](NOTICE) e [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

**Contato oficial: [sac@securityops.co](mailto:sac@securityops.co).**
Este é o único e-mail oficial do projeto. `zupt@riseup.net` não tem relação
com o ZUPT. Relate vulnerabilidades conforme [SECURITY.md](SECURITY.md).
