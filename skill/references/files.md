# Container files

teletap reads and changes files in a container from the node, through `/proc/<pid>/root` of the container's process. The container needs no shell, `ls` or `tar`, so this works for distroless images where `kubectl cp` and `kubectl exec` do not.

```python
tt.files("shop/api", "/etc/app")                       # list a directory: mode, owner, size, symlink targets
tt.read_file("shop/api", "/etc/app/config.yaml")       # bytes of a regular file
tt.write_file("shop/api", "/tmp/flags.json", '{"debug": true}', mode=0o600, uid=1000)
tt.copy_from("shop/app=db", "/var/lib/postgresql/data/log", "./pglog", container="postgres")
tt.copy_to("shop/api", "./conf", "/etc/app/conf.d")    # a local directory's entries go into the directory

tt.mkdir("shop/api", "/tmp/cache/a", mode=0o700)       # like mkdir -p
tt.symlink("shop/api", "/etc/app/current", "conf.d/v2")
tt.move("shop/api", "/tmp/a.json", "/tmp/b.json")      # rename, on one filesystem
tt.chmod("shop/api", "/tmp/cache", 0o750, recursive=True)
tt.chown("shop/api", "/tmp/cache", 1000, 1000, recursive=True)
tt.remove("shop/api", "/tmp/cache", recursive=True)    # returns what was removed
```

- `pod` selects one pod; it is an error if it matches several. `container=` is needed if the pod has several containers, and the container must be running.
- Paths are absolute, as seen in the container: its volumes, ConfigMaps and Secrets are there, and symlinks and `..` stay inside it.
- Reads and writes follow symlinks. `chmod`, `chown`, `move` and `remove` act on a symlink itself, and so does `files(..., follow=False)`. A symlink has no mode; a recursive `chmod` leaves symlinks out.
- What is created gets mode 0644 (0755 for a directory) and owner root unless `mode`, `uid` or `gid` is given. What exists keeps its mode and owner unless they are given. Missing directories on the way are created with mode 0755.
- `copy_to` of a directory sends its entries with their local modes and modification times, all owned by `uid`:`gid` (default root). `mode` is then for the directory itself.
- `copy_from` of a directory skips FIFOs, sockets and devices, and copies hard links as separate files.
- `move` cannot cross filesystems: between volumes, or a directory that comes from the image, fails.
- `remove(recursive=True)` also removes the contents of volumes mounted below the directory.
- Owner IDs are as seen in the container, mapped through its user namespace. An owner the namespace does not map shows as 65534 and cannot be set.
- Errors carry the HTTP status in `TeletapError.status`: 404 no such file, 409 a directory not empty or a file in the way, 400 a read-only filesystem (ConfigMap or Secret volume, `readOnlyRootFilesystem`) or an invalid request.
- Files written to the container's root filesystem are lost when the container restarts. Files in a volume stay.

REST API: `/pods/{namespace}/{pod}/containers/{container}/files?path=/abs/path` with `GET` (content, a directory as tar; `Accept: application/json` describes, `follow=false` for a symlink itself), `PUT` (a file; `type=directory` or a tar body for a directory; `target=` for a symlink), `PATCH` (`{"mode", "uid", "gid", "path"}`, a new `path` moves) and `DELETE`.
