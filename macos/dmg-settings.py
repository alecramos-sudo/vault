# dmgbuild settings for the Vault DMG. release.sh passes the app with -D app=<path>.
import os.path

application = defines.get("app", "build/release/export/vault.app")  # noqa: F821 (dmgbuild defines it)
appname = os.path.basename(application)

format = "UDZO"
filesystem = "HFS+"
size = None

files = [application]
symlinks = {"Applications": "/Applications"}
hide_extension = [appname]

icon_locations = {
    appname: (160, 190),
    "Applications": (480, 190),
}

background = "builtin-arrow"
show_status_bar = False
show_tab_view = False
show_toolbar = False
show_pathbar = False
show_sidebar = False
window_rect = ((200, 120), (640, 400))
default_view = "icon-view"
show_icon_preview = False
arrange_by = None
icon_size = 128
text_size = 13
include_icon_view_settings = True
include_list_view_settings = False
