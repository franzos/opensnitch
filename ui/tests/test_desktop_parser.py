import os

import pytest

from opensnitch import desktop_parser
from opensnitch.desktop_parser import LinuxDesktopParser

DEFAULT_ICON = "default-icon"


@pytest.fixture(autouse=True)
def mock_message_dialogs():
    yield


@pytest.fixture(autouse=True)
def reset_node_before_each_test():
    yield


@pytest.fixture
def system(tmp_path, monkeypatch):
    """A store, a profile linking into it, and a data dir, all under tmp_path."""
    root = tmp_path.resolve()
    store = root / "store"
    profile_bin = root / "profile" / "bin"
    apps = root / "share" / "applications"
    for d in (profile_bin, apps):
        d.mkdir(parents=True)

    monkeypatch.setattr(desktop_parser, "is_pyinotify_available", False)
    monkeypatch.setenv("XDG_DATA_DIRS", str(root / "share"))
    monkeypatch.setenv("PATH", str(profile_bin))

    class System:
        data_dir = root / "share"

        def binary(self, item, name):
            path = store / item / "bin" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("")
            path.chmod(0o755)
            return path

        def link(self, target):
            link = profile_bin / target.name
            link.symlink_to(target)
            return link

        def desktop(self, basename, exec_line, name, icon="some-icon"):
            lines = ["[Desktop Entry]", "Type=Application",
                     "Name=%s" % name, "Exec=%s" % exec_line]
            if icon is not None:
                lines.append("Icon=%s" % icon)
            path = apps / (basename + ".desktop")
            path.write_text("\n".join(lines) + "\n")
            return path

        def parser(self):
            return LinuxDesktopParser()

    return System()


def name_of(parser, path):
    return parser.get_info_by_path(str(path), DEFAULT_ICON)[0]


def test_relative_exec_registers_realpath(system):
    target = system.binary("aaa-foo-1.0", "foo")
    link = system.link(target)
    system.desktop("org.example.Foo", "foo %U", "Foo App")
    parser = system.parser()

    assert name_of(parser, link) == "Foo App"
    assert name_of(parser, target) == "Foo App"


def test_profile_path_resolves_to_store_exec(system):
    target = system.binary("aaa-foo-1.0", "foo")
    link = system.link(target)
    system.desktop("org.example.Foo", str(target), "Foo App")
    parser = system.parser()

    assert name_of(parser, link) == "Foo App"


def test_icon_name_is_not_matched_against_data_dir(system):
    icon = system.data_dir / "icons" / "hicolor" / "48x48" / "apps" / "foo.png"
    icon.parent.mkdir(parents=True)
    icon.write_text("")

    assert LinuxDesktopParser.discover_app_icon("share") is None
    assert LinuxDesktopParser.discover_app_icon("foo") == str(icon)


def test_exec_under_symlinked_directory_registers_realpath(system, tmp_path, monkeypatch):
    target = system.binary("aaa-foo-1.0", "foo")
    linked_bin = tmp_path.resolve() / "linked-bin"
    linked_bin.symlink_to(target.parent)
    monkeypatch.setenv("PATH", str(linked_bin))
    system.desktop("org.example.Foo", "foo", "Foo App")
    parser = system.parser()

    assert not os.path.islink(linked_bin / "foo")
    assert name_of(parser, linked_bin / "foo") == "Foo App"
    assert name_of(parser, target) == "Foo App"


def test_wrapped_binary_resolves_to_app(system):
    wrapper = system.binary("aaa-foo-1.0", "foo")
    wrapped = system.binary("aaa-foo-1.0", ".foo-real")
    system.link(wrapper)
    profile_wrapped = system.link(wrapped)
    other = system.binary("bbb-bar-1.0", "bar")
    system.desktop("org.example.Foo", "foo", "Foo App")
    parser = system.parser()

    assert name_of(parser, profile_wrapped) == "Foo App"
    assert name_of(parser, wrapper) == "Foo App"
    assert name_of(parser, wrapped) == "Foo App"

    name, icon, desc, desktop_file = parser.get_info_by_path(str(other), DEFAULT_ICON)
    assert name == "bar"
    assert icon == parser.terminal_icon
    assert desktop_file is None


def test_wrapped_name_without_desktop_file_is_unwrapped(system):
    wrapped = system.binary("aaa-foo-1.0", ".foo-real")
    profile_wrapped = system.link(wrapped)
    parser = system.parser()

    assert name_of(parser, wrapped) == "foo"
    assert name_of(parser, profile_wrapped) == "foo"


def test_fixes_still_apply(system):
    target = system.binary("aaa-foo-1.0", "foo")
    system.desktop("org.example.Foo", str(target), "Foo App")
    parser = system.parser()
    parser.fixes = {"/opt/foo/foo.orig": str(target)}

    assert name_of(parser, "/opt/foo/foo.orig") == "Foo App"
    assert name_of(parser, "/opt/foo/other.orig") == "other.orig"


def test_fixed_path_falls_back_to_original_basename(system):
    system.desktop("firefox", "/opt/launcher/start-firefox", "Firefox")
    parser = system.parser()
    parser.fixes = {"/usr/lib/firefox/firefox": "/usr/lib/firefox/firefox.sh"}

    assert name_of(parser, "/usr/lib/firefox/firefox") == "Firefox"
    assert name_of(parser, "/usr/lib/other/other") == "other"


def test_icons_found_under_xdg_data_dirs(system):
    icon = system.data_dir / "icons" / "hicolor" / "48x48" / "apps" / "foo.png"
    icon.parent.mkdir(parents=True)
    icon.write_text("")
    target = system.binary("aaa-foo-1.0", "foo")
    system.desktop("foo", str(target), "Foo App", icon=None)
    parser = system.parser()

    assert LinuxDesktopParser.discover_app_icon("foo") == str(icon)
    assert parser.get_info_by_path(str(target), DEFAULT_ICON)[1] == str(icon)
    assert LinuxDesktopParser.discover_app_icon("bar") is None


def test_unset_xdg_data_dirs_uses_defaults(system, monkeypatch):
    assert desktop_parser.data_dirs() == [str(system.data_dir)]

    monkeypatch.delenv("XDG_DATA_DIRS")
    assert desktop_parser.data_dirs() == ["/usr/local/share", "/usr/share"]
    assert desktop_parser.desktop_paths() == [
        os.path.join("/usr/local/share", "applications"),
        os.path.join("/usr/share", "applications"),
    ]
