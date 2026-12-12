"""Command models. :func:`default_registry` is the explicit list of models
shipped with the analyzer; there is no discovery."""
from __future__ import annotations

from .awk import Awk
from .base import CommandModel, CommandRegistry
from .cat import Cat
from .checksum import Checksum
from .files import Chmod, Mkdir, Ownership, Rm, Tee, Touch
from .mktemp import Mktemp
from .processes import Kill, Killall, Pkill, Taskkill
from .system import Dd, Power, Shutdown, Umount, WindowsShutdown
from .privilege import Doas, Gsudo, Pkexec, Run0, Runas, Su, Sudo, WindowsSudo
from .lines import HeadTail, Nl
from .sysinfo import (Date, Df, Du, Hostname, Ipconfig, Sleep, Ss, Sysctl, Where, WindowsTimeout,
                      report_models)
from . import filters, packages, tools, windows_tools
from .sql import SqlClient, WindowsSqlClient
from .docker import Docker, WindowsDocker
from .interpreters import Compiler, Java, Node, Python, WindowsCompiler, WindowsJava, WindowsNode, WindowsPython
from .wrappers import Env, Timeout, Xargs
from .admin import (Certutil, Cipher, Diskpart, Fdisk, Format, Javap, Journalctl, Mshta, Net, Netsh,
                    NvidiaSmi, Reg, Sc, Schtasks, Setx, Systemctl, Vssadmin, Wevtutil, Wipefs, WindowsJavap)
from .find import Find
from .network import Curl, Netcat, Rsync, Scp, Socat, WindowsCurl, WindowsNcat, WindowsScp, Wget
from . import android, attributes, remote
from .git import Git, WindowsGit
from .github import GitHub, WindowsGitHub
from .sed import Sed
from .compare import Diff, Sort, Uniq
from .fileinfo import FileCommand, Man, StatCommand
from .reading import Grep, Ls, Pager, Rg, Wc
from .text_tools import Basename, Cut, Dirname
from .transfer import Cp, Mv


def default_models() -> list[CommandModel]:
    return [Cat(), Checksum(), Cut(), Basename(), Dirname(), Mktemp(), Rm(), Mkdir(), Touch(), Tee(), Chmod(), Ownership(),
            Cp(), Mv(), Ls(), Grep(), Rg(), Pager(), Wc(), Awk(), Kill(), Pkill(), Killall(), Taskkill(),
            Power(), Shutdown(), WindowsShutdown(), Umount(), Dd(),
            Sudo(), Su(), Doas(), Pkexec(), Run0(), Runas(), WindowsSudo(), Gsudo(),
            HeadTail(), Nl(), Timeout(), Xargs(), Df(), Du(), Ss(), Hostname(), Sysctl(), Date(), Ipconfig(),
            Where(), Sleep(), WindowsTimeout(), *report_models(), Find(),
            Sed(), Diff(), Sort(), Uniq(), StatCommand(), FileCommand(), Man(),
            Curl(), WindowsCurl(), Wget(), Scp(), WindowsScp(), Rsync(), Netcat(), WindowsNcat(), Socat(),
            Git(), WindowsGit(), GitHub(), WindowsGitHub(), Env(),
            Format(), Diskpart(), Vssadmin(), Cipher(), Wevtutil(), Setx(), Reg(), Netsh(), Net(), Mshta(), Certutil(), Sc(),
            Schtasks(), Systemctl(), Journalctl(), Fdisk(), Wipefs(), NvidiaSmi(), Javap(), WindowsJavap(),
            *packages.POSIX, *packages.WINDOWS, Python(), WindowsPython(),
            Node(), WindowsNode(), Java(), WindowsJava(), Compiler(), WindowsCompiler(), SqlClient(), WindowsSqlClient(), Docker(), WindowsDocker(), *filters.MODELS, *tools.MODELS, *windows_tools.MODELS,
            *attributes.MODELS, *android.MODELS, *remote.MODELS]


def default_registry() -> CommandRegistry:
    return CommandRegistry(default_models())
