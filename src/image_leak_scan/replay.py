"""Replay layers in order to get the final filesystem and what the layers hide.

Union filesystems (overlayfs, and the OCI image spec they implement) apply each layer
on top of the ones below:

* ``dir/.wh.name`` deletes ``dir/name`` (and everything under it) from lower layers;
* ``dir/.wh..wh..opq`` hides everything that lower layers put in ``dir``;
* a file replaces whatever was at its path, and a non-directory replaces a
  directory together with its contents.

Whiteouts of a layer apply before the files of that layer. Anything hidden this way
is recorded as :class:`Removed`: the container does not see it, but its bytes are
still in the layer that added it.
"""

from __future__ import annotations

import posixpath
from dataclasses import dataclass, field

from image_leak_scan.layers import DIR, FILE, Entry, LayerContents

DELETED = "deleted"
REPLACED = "replaced"


@dataclass(slots=True)
class Removed:
    """A file version hidden by a later layer.

    ``by_layer`` is the layer that hid it, ``root`` the path that layer deleted or
    replaced (a parent directory when a whole tree went), ``how`` is ``deleted`` or
    ``replaced``.
    """

    entry: Entry
    by_layer: int
    root: str
    how: str


@dataclass
class Filesystem:
    """The merged view of the layers applied so far."""

    entries: dict[str, Entry] = field(default_factory=dict)
    children: dict[str, set[str]] = field(default_factory=dict)
    removed: list[Removed] = field(default_factory=list)

    def apply(self, number: int, contents: LayerContents) -> None:
        for directory in contents.opaques:
            for child in sorted(self.children.get(directory, ())):
                self._remove_tree(child, number, directory, DELETED)
        for path in contents.whiteouts:
            self._remove_tree(path, number, path, DELETED)
        for entry in contents.entries:
            self._add(entry, number)

    def hidden_files(self) -> list[Removed]:
        """Hidden regular files whose bytes differ from what the final filesystem shows."""
        result: list[Removed] = []
        for record in self.removed:
            entry = record.entry
            if entry.kind != FILE:
                continue
            current = self.entries.get(entry.path)
            if current is not None and current.kind == FILE and current.sha256 == entry.sha256:
                continue  # the same bytes are still visible, so nothing is hidden
            result.append(record)
        return result

    # Internals ---------------------------------------------------------------------

    def _add(self, entry: Entry, number: int) -> None:
        path = entry.path
        self._ensure_parents(path, number)
        old = self.entries.get(path)
        if old is not None:
            if old.kind == DIR and entry.kind == DIR:
                self.entries[path] = entry
                return
            if old.kind == DIR:
                for child in sorted(self.children.get(path, ())):
                    self._remove_tree(child, number, path, REPLACED)
                self.children.pop(path, None)
            elif old.layer != number or old.sha256 != entry.sha256 or old.kind != entry.kind:
                self.removed.append(Removed(old, number, path, REPLACED))
        self.entries[path] = entry
        self.children.setdefault(posixpath.dirname(path), set()).add(path)

    def _ensure_parents(self, path: str, number: int) -> None:
        parent = posixpath.dirname(path)
        missing: list[str] = []
        while parent != "/":
            existing = self.entries.get(parent)
            if existing is not None and existing.kind == DIR:
                break
            if existing is not None:
                # A file or symlink sits where this layer needs a directory.
                self._remove_tree(parent, number, parent, REPLACED)
            missing.append(parent)
            parent = posixpath.dirname(parent)
        for directory in reversed(missing):
            self.entries[directory] = Entry(directory, number, DIR)
            self.children.setdefault(posixpath.dirname(directory), set()).add(directory)

    def _remove_tree(self, path: str, number: int, root: str, how: str) -> None:
        if path not in self.entries:
            return
        siblings = self.children.get(posixpath.dirname(path))
        if siblings is not None:
            siblings.discard(path)
        stack = [path]
        while stack:
            current = stack.pop()
            entry = self.entries.pop(current, None)
            stack.extend(self.children.pop(current, ()))
            if entry is not None:
                self.removed.append(Removed(entry, number, root, how))
