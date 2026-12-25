<img src=".github/logo.svg" width="72" height="72" alt="">

# pathwhy

Explains why a user or process can or cannot read, write, execute, create or delete a path.

Not released yet.

## Install and update

```sh
curl -fsSL https://raw.githubusercontent.com/umpty/install/main/install.sh | sh -s -- pathwhy
```

Run the same command again to update. With Homebrew: `brew install umpty/tap/pathwhy` and `brew upgrade`.

## Usage

```sh
sudo pathwhy read /srv/media/films/dune.mkv --user jellyfin
```

```
denied    jellyfin cannot read /srv/media/films/dune.mkv
because   entering /srv/media takes x. jellyfin is neither its owner ann nor in its group media, and others have ---
and       reading /srv/media/films/dune.mkv takes r. jellyfin is neither its owner ann nor in its group media, and others have ---
fix       setfacl -m u:jellyfin:--x /srv/media
          setfacl -m u:jellyfin:r-- /srv/media/films/dune.mkv
```

The first reason is the one that decides. The later ones would refuse next. Nothing is changed: the fix is yours to run. It gives the missing right to this one user and to nobody else.

Without `--user` the question is about yourself. More examples:

```sh
pathwhy write notes.txt
pathwhy delete /tmp/report --user ann
pathwhy create /srv/uploads/new.jpg --user www-data
pathwhy execute /opt/app/run --steps
pathwhy read /srv/media/films --user jellyfin --group media
sudo pathwhy write /var/lib/app --pid 812
```

`--group` asks what a membership would change, before you give it. `--pid` asks for a running process, with the groups and capabilities it really has, and in the files it sees, also inside a container.

Run it with `sudo` when a directory on the way is closed to you.

### In a script

```sh
pathwhy read --quiet /etc/ssl/private/site.key --user www-data || exit 1
pathwhy write --json /srv/uploads /srv/cache --user www-data
```

| Exit code | |
|---|---|
| 0 | allowed |
| 1 | denied, for at least one path |
| 2 | wrong usage |
| 3 | unknown, because something could not be judged or examined |

`pathwhy help read` describes the JSON output. `pathwhy completions <shell>` prints a completion script and `pathwhy man` the manual page.

### What it judges

- Every directory on the path, and every symbolic link in it.
- Owner, group and mode, access control lists with their mask, and the capabilities of the process.
- The sticky bit, immutable and append-only flags, and read-only, `noexec` and `nodev` mounts.
- `fs.protected_symlinks`, which stops even root, and mounts that a user made for nobody else.
- The interpreter of a script, and whether it can read the script.

Where something else has a say, the answer is `unknown` and names it: SELinux, AppArmor, network file systems, `/proc` and other file systems with rules of their own, user namespaces, and on macOS the privacy and system integrity protection. For yourself the kernel is asked too, which settles most of these. Not seen at all are Landlock, seccomp and a full disk or quota.

### How it is tested

`make kernel` makes random directory trees with owners, modes, access lists, flags, links and mounts, asks about random paths in them, and then really tries each access as each user. The answer and the error have to be the same every time. It also runs the suggested commands, and checks that they are enough and that no other user gained or lost anything.

## Development

```sh
make check
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
