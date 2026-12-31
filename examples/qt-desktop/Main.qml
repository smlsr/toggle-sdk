// SPDX-License-Identifier: MIT
// Reference Qt Quick / QML view consuming Toggle::toggle_qt via RegisterQmlSingleton.
// Register in main.cpp:
//   toggle::qt::RegisterQmlSingleton("Toggle.Flags", 1, 0, "ToggleFlags", flags);
import QtQuick 2.15
import QtQuick.Controls 2.15
import Toggle.Flags 1.0

ApplicationWindow {
    width: 520
    height: 320
    visible: true
    title: "Toggle Qt Quick Example"

    // Reactive properties re-evaluate automatically whenever ToggleFlags.flagsUpdated fires.
    readonly property bool darkMode: ToggleFlags.revision >= 0 &&
                                     ToggleFlags.boolValue("ui.dark_mode", false)
    readonly property bool copilotEnabled: ToggleFlags.revision >= 0 &&
                                           ToggleFlags.boolValue("agent.copilot.enabled", false)
    readonly property string banner: ToggleFlags.revision >= 0
                                     ? ToggleFlags.stringValue("desktop.welcome.banner", "Standard Desktop Mode")
                                     : "Standard Desktop Mode"

    color: darkMode ? "#111827" : "#f8fafc"

    Column {
        anchors.centerIn: parent
        spacing: 12

        Label {
            text: banner
            color: darkMode ? "#f8fafc" : "#0f172a"
            font.pixelSize: 18
            font.bold: true
        }

        Label {
            text: "AI Copilot: " + (copilotEnabled ? "ENABLED" : "disabled") +
                  " (state=" + ToggleFlags.state + ", rev=" + ToggleFlags.revision + ")"
            color: darkMode ? "#cbd5e1" : "#334155"
        }

        Button {
            text: "Refresh Now"
            onClicked: ToggleFlags.refreshNow()
        }

        Label {
            text: "Toggle Qt SDK v" + ToggleFlags.version
            color: darkMode ? "#94a3b8" : "#64748b"
            font.pixelSize: 11
        }
    }
}
