import QtQuick
import QtQuick.Shapes

// Monochrome line icons on a 24-unit grid matching Folio's stroke weight and
// Hyprland rounding (sharp caps and joins when rounding is 0).
Item {
    id: glyph

    property string name: "lock"
    property color color: theme.foreground
    property real size: 16
    property real stroke: 1.6
    property bool scaled: true

    readonly property real effectiveSize: scaled ? Math.round(size * theme.textScale) : size
    readonly property real r: theme.radius > 0 ? 2 : 0

    implicitWidth: effectiveSize
    implicitHeight: effectiveSize

    function circle(cx, cy, rad) {
        return "M" + (cx - rad) + " " + cy
             + "a" + rad + " " + rad + " 0 1 0 " + (2 * rad) + " 0"
             + "a" + rad + " " + rad + " 0 1 0 " + (-2 * rad) + " 0"
    }

    function box(x, y, w, h, rad) {
        if (rad <= 0)
            return "M" + x + " " + y + "h" + w + "v" + h + "h" + (-w) + "z"
        const x2 = x + w
        const y2 = y + h
        return "M" + (x + rad) + " " + y + "H" + (x2 - rad) + "Q" + x2 + " " + y + " " + x2 + " " + (y + rad)
             + "V" + (y2 - rad) + "Q" + x2 + " " + y2 + " " + (x2 - rad) + " " + y2
             + "H" + (x + rad) + "Q" + x + " " + y2 + " " + x + " " + (y2 - rad)
             + "V" + (y + rad) + "Q" + x + " " + y + " " + (x + rad) + " " + y + "Z"
    }

    readonly property string path: {
        switch (name) {
        case "lock":
            return box(5, 11, 14, 10, r) + "M8 11V7.5a4 4 0 0 1 8 0V11M12 15v2.5"
        case "login":
            return circle(8.5, 12, 3.5) + "M12 12h8M17 12v3M20 12v2.5"
        case "note":
            return box(5, 3, 14, 18, r) + "M8.5 8.5h7M8.5 12h7M8.5 15.5h4.5"
        case "card":
            return box(3, 5, 18, 14, r) + "M3 10h18M7 15h4"
        case "identity":
            return circle(12, 8.5, 3.5) + "M5.5 20a6.5 5 0 0 1 13 0"
        case "search":
            return circle(10.5, 10.5, 6) + "M15 15l5 5"
        case "plus":
            return "M12 5v14M5 12h14"
        case "help":
            return circle(12, 12, 9) + "M9.5 9.5a2.5 2.5 0 0 1 5 .5c0 1.8-2.5 2.2-2.5 4M12 17.5v.5"
        case "chevron-down":
            return "M6 9l6 6 6-6"
        default:
            return box(5, 3, 14, 18, r)
        }
    }

    Shape {
        anchors.fill: parent
        preferredRendererType: Shape.CurveRenderer

        ShapePath {
            strokeColor: glyph.color
            fillColor: "transparent"
            strokeWidth: glyph.stroke
            capStyle: theme.radius > 0 ? ShapePath.RoundCap : ShapePath.SquareCap
            joinStyle: theme.radius > 0 ? ShapePath.RoundJoin : ShapePath.MiterJoin
            scale: Qt.size(glyph.effectiveSize / 24, glyph.effectiveSize / 24)
            PathSvg { path: glyph.path }
        }
    }
}
