import QtQuick

// Plain text in the Omarchy fixed-width font, scaled by the desktop's text
// scale. Always PlainText so vault fields never parse as HTML or rich text.
Text {
    property real size: 13
    font.family: theme.fontFamily
    font.pixelSize: Math.round(size * theme.textScale)
    color: theme.foreground
    textFormat: Text.PlainText
}
