from threading import Lock
import configparser
import threading
import glob
import os
import re
import locale

is_pyinotify_available = True
try:
    import pyinotify
except Exception as e:
    is_pyinotify_available = False
    print("Error importing pyinotify:", e)

DEFAULT_DATA_DIRS = '/usr/local/share:/usr/share'
WRAPPED_NAME = re.compile(r'^\.(.+)-real$')

def data_dirs():
    dirs = os.getenv('XDG_DATA_DIRS') or DEFAULT_DATA_DIRS
    return [d for d in dirs.split(':') if d]

def desktop_paths():
    return [os.path.join(d, 'applications') for d in data_dirs()]

def unwrap(path):
    """Map dir/.foo-real, the binary behind a wrapper script, to dir/foo."""
    dirname, basename = os.path.split(path)
    wrapped = WRAPPED_NAME.match(basename)
    if wrapped is None:
        return None
    return os.path.join(dirname, wrapped.group(1))

class LinuxDesktopParser(threading.Thread):
    def __init__(self):
        threading.Thread.__init__(self)
        self.lock = Lock()
        self.daemon = True
        self.running = False
        self.apps = {}
        self.apps_by_name = {}
        self.get_locale()
        # some things are just weird
        # (not really, i don't want to keep track of parent pids
        # just because of icons though, this hack is way easier)
        self.fixes = {
            '/opt/google/chrome/chrome': '/opt/google/chrome/google-chrome',
            '/usr/lib/firefox/firefox': '/usr/lib/firefox/firefox.sh',
            '/usr/bin/pidgin.orig': '/usr/bin/pidgin'
        }

        self.terminal_icon = os.path.join(
           os.path.abspath(os.path.dirname(__file__)),
            "res/terminal.svg"
        )

        for desktop_path in desktop_paths():
            if not os.path.exists(desktop_path):
                continue
            for desktop_file in glob.glob(os.path.join(desktop_path, '*.desktop')):
                self._parse_desktop_file(desktop_file)

        if is_pyinotify_available:
            self.start()

    def get_locale(self):
        try:
            self.locale = locale.getlocale()[0]
            self.locale_country = self.locale.split("_")[0]
        except Exception:
            self.locale = ""
            self.locale_country = ""

    def _parse_exec(self, cmd):
        try:
            is_flatpak = re.search(r'^/usr/[s]*bin/flatpak.*--command=([a-zA-Z0-9-_\/\.\+]+)', cmd)
            if is_flatpak:
                return is_flatpak.group(1)

            # remove stuff like %U
            cmd = re.sub( r'%[a-zA-Z]+', '', cmd)
            # remove 'env .... command'
            cmd = re.sub( r'^env\s+[^\s]+\s', '', cmd)
            # split && trim
            cmd = cmd.split(' ')[0].strip()
            # remove quotes
            cmd = re.sub( r'["\']+', '', cmd)

            # check if we need to resolve the path
            if len(cmd) > 0 and cmd[0] != '/':
                for path in os.environ["PATH"].split(os.pathsep):
                    filename = os.path.join(path, cmd)
                    if os.path.exists(filename):
                        cmd = filename
                        break

        except Exception as e:
            print("desktop_parser._parse_exec() exception:", e)

        return cmd

    def get_app_description(self, parser):
        try:
            desc = parser.get('Desktop Entry', 'Comment[%s]' % self.locale_country, raw=True, fallback=None)
            if desc == None:
                desc = parser.get('Desktop Entry', 'Comment[%s]' % self.locale, raw=True, fallback=None)

            if desc == None:
                desc = parser.get('Desktop Entry', 'Comment', raw=True, fallback=None)

            return desc
        except:
            return None

    @staticmethod
    def discover_app_icon(app_name):
        # more hacks
        # normally qt will find icons if the system is configured properly.
        # if it's not, qt won't be able to find the icon by using QIcon().fromTheme(""),
        # so we fallback to try to determine if the icon exist in some well known system paths.
        for data_dir in data_dirs():
            for idir in glob.glob(os.path.join(data_dir, 'icons/*/*/apps/*')):
                if app_name in os.path.basename(idir):
                    return idir

        return None

    def _parse_desktop_file(self, desktop_path):
        parser = configparser.ConfigParser(strict=False)  # Allow duplicate config entries
        try:
            basename = os.path.basename(desktop_path)[:-8]
            parser.read(desktop_path, 'utf8')

            cmdline = parser.get('Desktop Entry', 'exec', raw=True, fallback=None)
            if cmdline == None:
                cmdline = parser.get('Desktop Entry', 'Exec', raw=True, fallback=None)
            if cmdline is None:
                return

            cmd  = self._parse_exec(cmdline)
            icon = parser.get('Desktop Entry', 'Icon', raw=True, fallback=None)
            name = parser.get('Desktop Entry', 'Name', raw=True, fallback=None)
            desc = self.get_app_description(parser)

            if name == "flatpak":
                return

            if icon == None:
                # Some .desktop files doesn't have the Icon entry
                # FIXME: even if we return an icon, if the DE is not properly configured,
                # it won't be loaded/displayed.
                icon = LinuxDesktopParser.discover_app_icon(basename)
                if icon == None:
                    icon = self.terminal_icon

            with self.lock:
                # The Exec entry may have an absolute path to a binary or just the binary with parameters.
                # /path/binary or binary, so save both
                self.apps[cmd] = (name, icon, desc, desktop_path)
                self.apps[basename] = (name, icon, desc, desktop_path)
                # the process path may be the target of a chain of symlinks
                if os.path.isabs(cmd):
                    self.apps[os.path.realpath(cmd)] = (name, icon, desc, desktop_path)
        except:
            print("Exception parsing .desktop file ", desktop_path)

    def get_info_by_path(self, path, default_icon):
        def_name = os.path.basename(unwrap(path) or path)
        names = [os.path.basename(path), def_name]
        # apply fixes
        for orig, to in self.fixes.items():
            if path == orig:
                path = to
                break

        candidates = [path, os.path.realpath(path)]
        for candidate in list(candidates):
            unwrapped = unwrap(candidate)
            if unwrapped is not None:
                candidates += [unwrapped, os.path.realpath(unwrapped)]
        candidates += names

        for candidate in candidates:
            app = self.apps.get(candidate)
            if app != None:
                return app

        # last try to get a default terminal icon
        icon = self.discover_app_icon(def_name)
        if icon == None:
            icon = self.terminal_icon

        return (def_name, icon, "", None)

    def get_info_by_binname(self, name, default_icon):
        def_name = os.path.basename(name)
        return self.apps.get(def_name, (def_name, default_icon, None))

    def run(self):
        self.running = True
        wm = pyinotify.WatchManager()
        notifier = pyinotify.Notifier(wm)

        def inotify_callback(event):
            if event.mask == pyinotify.IN_CLOSE_WRITE:
                self._parse_desktop_file(event.pathname)

            elif event.mask == pyinotify.IN_DELETE:
                with self.lock:
                    for cmd, data in self.apps.items():
                        if data[2] == event.pathname:
                            del self.apps[cmd]
                            break

        for p in desktop_paths():
            if os.path.exists(p):
                wm.add_watch(p,
                             pyinotify.IN_CLOSE_WRITE | pyinotify.IN_DELETE,
                             inotify_callback)
        notifier.loop()
