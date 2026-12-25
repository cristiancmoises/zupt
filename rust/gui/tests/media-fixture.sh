#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Create original, non-sensitive media for the native Qt playback test.
# usage: media-fixture.sh DIRECTORY [formats]
# The optional "formats" set holds one sample of every supported extension
# for the documentation screenshots.
set -eu
: "${ZUPT_BIN:?Set ZUPT_BIN to the absolute path of the matching CLI}"
: "${1:?Supply a new fixture directory}"
set_name=${2:-playback}
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
umask 077
mkdir "$1"
cd "$1"

# Keep a reproducible palette, size and frame count across codecs.
sample() {
    target=$1
    colors=$2
    shift 2
    ffmpeg -nostdin -v error -filter_threads 1 -f lavfi \
        -i "gradients=s=640x360:r=12:d=4:n=3:seed=42:speed=0.15:$colors" \
        -an -threads 1 "$@" "$target"
}

if [ "$set_name" = documents ]; then
    # Documents, audio and a few images for the document captures.
    sample Aurora.png "c0=0x073149:c1=0x21d7ab:c2=0xc9fb8b:type=spiral" -frames:v 1
    sample Coral.gif "c0=0xed3455:c1=0xffbe50:c2=0x39134a:type=circular" \
        -vf "split[frames][palette];[palette]palettegen[colors];[frames][colors]paletteuse=dither=none" -loop 0
    sample Solstice.mp4 "c0=0x0e2b51:c1=0xdc6143:c2=0xfecf93:type=spiral" -c:v mpeg4 -q:v 3 -pix_fmt yuv420p
    "${PYTHON:-python3}" -B "$here/document-samples.py" .
    printf '%s\n' 'synthetic media' | "$ZUPT_BIN" compress --pass-fd 0 --store demo.zupt \
        Report.pdf Letter.docx Budget.xlsx Pitch.pptx Aurora.png Notes.txt Theme.wav \
        Legacy.doc Sales.xls Slides.ppt Coral.gif Solstice.mp4 Proposal.odt Memo.rtf Stock.ods
    exit 0
fi

if [ "$set_name" = formats ]; then
    sample Aurora.png "c0=0x073149:c1=0x21d7ab:c2=0xc9fb8b:type=spiral" -frames:v 1
    sample Coral.gif "c0=0xed3455:c1=0xffbe50:c2=0x39134a:type=circular" \
        -vf "split[frames][palette];[palette]palettegen[colors];[frames][colors]paletteuse=dither=none" -loop 0
    sample Eclipse.webp "c0=0x03a6a6:c1=0x112540:c2=0xedc8a3:type=spiral" -c:v libwebp_anim -loop 0
    sample Daybreak.jpg "c0=0x192e58:c1=0xf69044:c2=0xffedd3:type=spiral:x0=325:y0=122:x1=56:y1=220" -frames:v 1
    sample Plum.bmp "c0=0x2d2458:c1=0x9c4f97:c2=0xeb9e80:type=radial:x0=145:y0=230:x1=465:y1=45" -frames:v 1
    sample Sunset.jpg "c0=0x343378:c1=0xe64058:c2=0xffcb96:type=linear" -frames:v 1
    sample Ocean.png "c0=0x06cfd0:c1=0x005488:c2=0x002432:type=circular" -frames:v 1
    sample Solstice.mp4 "c0=0x0e2b51:c1=0xdc6143:c2=0xfecf93:type=spiral" -c:v mpeg4 -q:v 3 -pix_fmt yuv420p
    sample Arctic.webm "c0=0xeafaff:c1=0x0a2860:c2=0x24cccc:type=spiral" -c:v libvpx -deadline realtime -pix_fmt yuv420p
    sample Glacier.mkv "c0=0xdff6ff:c1=0x3a7ca5:c2=0x16425b:type=spiral" -c:v libvpx -deadline realtime -b:v 2M -pix_fmt yuv420p
    sample Canyon.mov "c0=0x5c2a12:c1=0xd9773b:c2=0xf6d6a8:type=spiral" -c:v mpeg4 -q:v 3 -pix_fmt yuv420p
    printf '%s\n' 'Synthetic note: text files open in the vault as plain text.' > Notes.txt
    sample Harbor.avi "c0=0x0b3954:c1=0x087e8b:c2=0xbfd7ea:type=spiral" -c:v mpeg4 -q:v 3 -pix_fmt yuv420p
    sample Meadow.ogv "c0=0x1b4332:c1=0x52b788:c2=0xd8f3dc:type=spiral" -c:v libtheora -q:v 7 -pix_fmt yuv420p
    sample Dune.mpeg "c0=0x7f4f24:c1=0xddb892:c2=0x582f0e:type=spiral" -c:v mpeg1video -r 24 -q:v 3 -f mpeg
    sample Reef.m4v "c0=0x03045e:c1=0x00b4d8:c2=0xcaf0f8:type=spiral" -c:v mpeg4 -q:v 3 -pix_fmt yuv420p
    printf '%s\n' 'synthetic media' | "$ZUPT_BIN" compress --pass-fd 0 --store demo.zupt \
        Aurora.png Coral.gif Eclipse.webp Daybreak.jpg Plum.bmp Sunset.jpg Ocean.png \
        Solstice.mp4 Arctic.webm Glacier.mkv Canyon.mov Notes.txt \
        Harbor.avi Meadow.ogv Dune.mpeg Reef.m4v
    exit 0
fi

sample Aurora.png "c0=0x073149:c1=0x21d7ab:c2=0xc9fb8b:type=spiral" -frames:v 1
sample Coral.gif "c0=0xed3455:c1=0xffbe50:c2=0x39134a:type=circular" \
    -vf "split[frames][palette];[palette]palettegen[colors];[frames][colors]paletteuse=dither=none" -loop 0
sample Eclipse.webp "c0=0x03a6a6:c1=0x112540:c2=0xedc8a3:type=spiral" -c:v libwebp_anim -loop 0
sample Solstice.mp4 "c0=0x0e2b51:c1=0xdc6143:c2=0xfecf93:type=spiral" -c:v mpeg4 -q:v 3 -pix_fmt yuv420p
sample Arctic.webm "c0=0xeafaff:c1=0x0a2860:c2=0x24cccc:type=spiral" -c:v libvpx -deadline realtime -pix_fmt yuv420p
sample Lagoon.jpg "c0=0x127d7e:c1=0x0b2454:c2=0xf0dd80:type=radial" -frames:v 1
sample Sunset.jpg "c0=0x343378:c1=0xe64058:c2=0xffcb96:type=linear" -frames:v 1
sample Ocean.png "c0=0x06cfd0:c1=0x005488:c2=0x002432:type=circular" -frames:v 1
sample Plum.bmp "c0=0x2d2458:c1=0x9c4f97:c2=0xeb9e80:type=radial:x0=145:y0=230:x1=465:y1=45" -frames:v 1
sample Daybreak.jpg "c0=0x192e58:c1=0xf69044:c2=0xffedd3:type=spiral:x0=325:y0=122:x1=56:y1=220" -frames:v 1
sample Moss.png "c0=0x0d3837:c1=0x6d9665:c2=0xf5dc8e:type=linear:x0=580:y0=0:x1=0:y1=360" -frames:v 1
sample Polar.png "c0=0x143f6f:c1=0x5296da:c2=0xbdebdc:type=circular:x0=224:y0=204:x1=485:y1=150" -frames:v 1
printf '%s\n' 'synthetic media' | "$ZUPT_BIN" compress --pass-fd 0 --store demo.zupt \
    Aurora.png Coral.gif Eclipse.webp Solstice.mp4 Arctic.webm Lagoon.jpg Sunset.jpg Ocean.png \
    Plum.bmp Daybreak.jpg Moss.png Polar.png
