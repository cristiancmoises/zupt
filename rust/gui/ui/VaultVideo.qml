// SPDX-License-Identifier: AGPL-3.0-or-later
import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import QtMultimedia

ColumnLayout {
    id: video
    property alias softwareSource: softwareFrame.source
    readonly property bool playing: player.playbackState === MediaPlayer.PlayingState && player.position > 1000
                                   && (player.hasVideo || player.hasAudio)
    function start(backend) {
        if (!backend.playVideo(player))
            return false;
        player.play();
        return true;
    }
    function timestamp(ms) {
        let seconds = Math.floor(ms / 1000);
        return Math.floor(seconds / 60) + ":" + String(seconds % 60).padStart(2, "0");
    }

    MediaPlayer {
        id: player
        objectName: "vaultPlayer"
        audioOutput: AudioOutput { id: sound }
        videoOutput: screen
    }
    Item {
        Layout.fillWidth: true
        Layout.fillHeight: true
        VideoOutput {
            id: screen
            anchors.fill: parent
            fillMode: VideoOutput.PreserveAspectFit
        }
        Image {
            id: softwareFrame
            anchors.fill: parent
            cache: false
            fillMode: Image.PreserveAspectFit
        }
        Label {
            anchors.centerIn: parent
            visible: player.error !== MediaPlayer.NoError
            text: "Cannot play this media. Check the file and available codecs."
        }
    }
    RowLayout {
        Layout.fillWidth: true
        ZuptButton {
            objectName: "vaultPlayPause"
            text: player.playbackState === MediaPlayer.PlayingState ? "Pause" : "Play"
            onClicked: player.playbackState === MediaPlayer.PlayingState ? player.pause() : player.play()
        }
        Label { text: video.timestamp(player.position) }
        Slider {
            id: timeline
            objectName: "vaultTimeline"
            Layout.fillWidth: true
            Accessible.name: "Media position"
            enabled: player.seekable && player.duration > 0
            from: 0
            to: Math.max(1, player.duration)
            value: player.position
            function seekTo(ms) { player.position = Math.round(ms); }
            onMoved: seekTo(value)
        }
        Label { text: video.timestamp(player.duration) }
        ZuptButton {
            objectName: "vaultMute"
            text: sound.muted ? "Unmute" : "Mute"
            onClicked: sound.muted = !sound.muted
        }
    }
}
