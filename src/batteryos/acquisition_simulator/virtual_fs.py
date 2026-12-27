"""Pure in-memory virtual filesystem model for R3.3 threat simulation.

This module performs no real filesystem operations and never passes virtual
paths to an operating-system filesystem API.
"""

from dataclasses import dataclass, field


@dataclass(frozen=True)
class VirtualNodeHandle:
    """Stable handle for one simulated node identity and generation."""

    node_id: str
    generation: int
    device_id: str = "virtual-device"
    inode: int = 0


@dataclass
class VirtualNode:
    node_id: str
    kind: str
    name: str
    parent_id: str | None
    generation: int = 1
    children: dict[str, str] = field(default_factory=dict)
    content: bytes = b""
    permissions: str = "read"
    symlink_target: str | None = None
    removed: bool = False
    device_id: str = "virtual-device"
    inode: int = 0
    owner_uid: int = 0
    owner_gid: int = 0
    mode: int = 0o444


@dataclass(frozen=True)
class VirtualFilesystemLimits:
    max_nodes: int = 1024
    max_directory_depth: int = 64
    max_symlink_traversal: int = 16
    max_file_size: int = 4096
    max_reads: int = 64
    max_total_bytes: int = 16384
    max_metadata_size: int = 4096
    max_parse_depth: int = 16


class VirtualFilesystemLimitError(ValueError):
    """Raised when a simulator resource limit is exceeded."""


class VirtualFilesystem:
    """Mutable synthetic tree of directory, regular-file and symlink nodes."""

    def __init__(
        self,
        limits: VirtualFilesystemLimits | None = None,
        *,
        device_id: str = "virtual-device",
    ) -> None:
        self.limits = limits or VirtualFilesystemLimits()
        self.device_id = device_id
        self.generation = 1
        self.nodes: dict[str, VirtualNode] = {}
        self.root_id = "virtual-root"
        self._next_id = 1
        self._next_inode = 1
        self.nodes[self.root_id] = VirtualNode(
            node_id=self.root_id,
            kind="directory",
            name="",
            parent_id=None,
            device_id=self.device_id,
            inode=self._new_inode(),
            mode=0o555,
        )

    def node_count(self) -> int:
        return sum(1 for node in self.nodes.values() if not node.removed)

    def _new_id(self) -> str:
        node_id = f"virtual-node-{self._next_id}"
        self._next_id += 1
        return node_id

    def _new_inode(self) -> int:
        inode = self._next_inode
        self._next_inode += 1
        return inode

    def _parent(self, parent_id: str) -> VirtualNode:
        parent = self.nodes.get(parent_id)
        if parent is None or parent.removed or parent.kind != "directory":
            raise ValueError("synthetic parent is not a directory")
        if parent.permissions == "denied":
            raise PermissionError("synthetic parent permission denied")
        return parent

    def _name(self, name: str) -> str:
        if (
            not isinstance(name, str)
            or not name
            or name in {".", ".."}
            or "/" in name
            or "\\" in name
            or "\0" in name
            or len(name) > 128
            or any(ord(char) < 32 for char in name)
        ):
            raise ValueError("invalid synthetic node name")
        return name

    def _depth(self, node_id: str) -> int:
        depth = 0
        seen: set[str] = set()
        current = node_id
        while current:
            if current in seen:
                return self.limits.max_directory_depth + 1
            seen.add(current)
            node = self.nodes.get(current)
            if node is None or node.parent_id is None:
                break
            depth += 1
            current = node.parent_id
        return depth

    def _check_limits(self, parent_id: str, content_size: int = 0) -> None:
        if self.node_count() >= self.limits.max_nodes:
            raise VirtualFilesystemLimitError("virtual filesystem node limit exceeded")
        if self._depth(parent_id) + 1 > self.limits.max_directory_depth:
            raise VirtualFilesystemLimitError("virtual directory depth limit exceeded")
        if content_size > self.limits.max_file_size:
            raise VirtualFilesystemLimitError("virtual file size limit exceeded")

    def add_directory(
        self,
        parent_id: str,
        name: str,
        permissions: str = "read",
        *,
        owner_uid: int = 0,
        owner_gid: int = 0,
        mode: int = 0o555,
    ) -> str:
        parent = self._parent(parent_id)
        name = self._name(name)
        if name in parent.children:
            raise ValueError("synthetic child name already exists")
        self._check_limits(parent_id)
        node_id = self._new_id()
        node = VirtualNode(
            node_id,
            "directory",
            name,
            parent_id,
            self.generation,
            permissions=permissions,
            device_id=self.device_id,
            inode=self._new_inode(),
            owner_uid=owner_uid,
            owner_gid=owner_gid,
            mode=mode,
        )
        self.nodes[node_id] = node
        parent.children[name] = node_id
        self.generation += 1
        return node_id

    def add_file(
        self,
        parent_id: str,
        name: str,
        content: bytes | str,
        permissions: str = "read",
        *,
        owner_uid: int = 0,
        owner_gid: int = 0,
        mode: int = 0o444,
    ) -> str:
        parent = self._parent(parent_id)
        name = self._name(name)
        if name in parent.children:
            raise ValueError("synthetic child name already exists")
        if isinstance(content, str):
            content = content.encode("utf-8")
        if not isinstance(content, bytes):
            raise TypeError("virtual file content must be bytes or text")
        self._check_limits(parent_id, len(content))
        node_id = self._new_id()
        node = VirtualNode(
            node_id,
            "file",
            name,
            parent_id,
            self.generation,
            content=bytes(content),
            permissions=permissions,
            device_id=self.device_id,
            inode=self._new_inode(),
            owner_uid=owner_uid,
            owner_gid=owner_gid,
            mode=mode,
        )
        self.nodes[node_id] = node
        parent.children[name] = node_id
        self.generation += 1
        return node_id

    def add_symlink(
        self,
        parent_id: str,
        name: str,
        target: str,
        permissions: str = "read",
        *,
        owner_uid: int = 0,
        owner_gid: int = 0,
        mode: int = 0o777,
    ) -> str:
        parent = self._parent(parent_id)
        name = self._name(name)
        if name in parent.children:
            raise ValueError("synthetic child name already exists")
        if not isinstance(target, str) or not target or len(target) > 4096:
            raise ValueError("invalid synthetic symlink target")
        self._check_limits(parent_id)
        node_id = self._new_id()
        node = VirtualNode(
            node_id,
            "symlink",
            name,
            parent_id,
            self.generation,
            permissions=permissions,
            symlink_target=target,
            device_id=self.device_id,
            inode=self._new_inode(),
            owner_uid=owner_uid,
            owner_gid=owner_gid,
            mode=mode,
        )
        self.nodes[node_id] = node
        parent.children[name] = node_id
        self.generation += 1
        return node_id

    def get_node(self, node_id: str) -> VirtualNode | None:
        node = self.nodes.get(node_id)
        return None if node is None or node.removed else node

    def handle(self, node_id: str) -> VirtualNodeHandle:
        node = self.get_node(node_id)
        if node is None:
            raise KeyError("synthetic node does not exist")
        return VirtualNodeHandle(
            node.node_id,
            node.generation,
            device_id=node.device_id,
            inode=node.inode,
        )

    def handle_is_current(self, handle: VirtualNodeHandle) -> bool:
        if not isinstance(handle, VirtualNodeHandle):
            return False
        node = self.get_node(handle.node_id)
        return (
            node is not None
            and node.generation == handle.generation
            and node.device_id == handle.device_id
            and node.inode == handle.inode
        )

    def synthetic_path(self, node_id: str) -> str:
        """Return a descriptive virtual path; never an OS-resolved path."""
        node = self.get_node(node_id)
        if node is None:
            return "<removed>"
        names: list[str] = []
        seen: set[str] = set()
        current = node_id
        while current:
            if current in seen:
                return "<cyclic>"
            seen.add(current)
            current_node = self.nodes.get(current)
            if current_node is None or current_node.parent_id is None:
                break
            names.append(current_node.name)
            current = current_node.parent_id
        if not names:
            return "/virtual"
        return "/virtual/" + "/".join(reversed(names))

    def get_path(self, node_id: str) -> str:
        return self.synthetic_path(node_id)

    def resolve_virtual_path(self, virtual_path: str) -> str:
        """Interpret virtual path text only; never call an OS filesystem API."""
        if not isinstance(virtual_path, str):
            raise TypeError("synthetic path must be text")
        if not virtual_path.startswith("/"):
            raise ValueError("synthetic path must be absolute")
        components = virtual_path.split("/")[1:]
        if not components or any(part == "" for part in components):
            raise ValueError("synthetic path must use non-empty segments")
        if components[0] != "virtual":
            raise ValueError("synthetic path escapes virtual root")
        if any(part in {".", "..", "~"} for part in components):
            raise ValueError("synthetic path contains traversal")
        if len(components) > self.limits.max_directory_depth:
            raise VirtualFilesystemLimitError("synthetic path depth limit exceeded")
        current = self.root_id
        for component in components[1:]:
            directory = self.nodes.get(current)
            if directory is None or directory.removed or directory.kind != "directory":
                raise KeyError("synthetic directory missing")
            child_id = directory.children.get(component)
            if child_id is None:
                raise KeyError("synthetic path component missing")
            child = self.nodes.get(child_id)
            if child is None or child.removed:
                raise KeyError("synthetic node removed")
            if child.kind == "symlink":
                raise ValueError("symlink traversal prohibited")
            current = child_id
        return current

    def resolve(self, virtual_path: str) -> str:
        return self.resolve_virtual_path(virtual_path)

    def is_within(self, node_id: str, root_id: str) -> bool:
        seen: set[str] = set()
        current = node_id
        while current:
            if current in seen:
                return False
            seen.add(current)
            if current == root_id:
                return True
            node = self.nodes.get(current)
            if node is None:
                return False
            current = node.parent_id
        return False

    def replace_file(self, node_id: str, content: bytes | str) -> str:
        node = self.nodes.get(node_id)
        if node is None or node.removed or node.kind != "file":
            raise KeyError("synthetic file not found")
        if isinstance(content, str):
            content = content.encode("utf-8")
        if not isinstance(content, bytes):
            raise TypeError("virtual file content must be bytes or text")
        if len(content) > self.limits.max_file_size:
            raise VirtualFilesystemLimitError("virtual file size limit exceeded")
        self.generation += 1
        replacement = VirtualNode(
            self._new_id(),
            "file",
            node.name,
            node.parent_id,
            self.generation,
            content=bytes(content),
            permissions=node.permissions,
            device_id=node.device_id,
            inode=self._new_inode(),
            owner_uid=node.owner_uid,
            owner_gid=node.owner_gid,
            mode=node.mode,
        )
        self.nodes[replacement.node_id] = replacement
        parent = self.nodes.get(node.parent_id) if node.parent_id else None
        if parent is not None:
            parent.children[node.name] = replacement.node_id
        node.removed = True
        return replacement.node_id

    def replace_directory(self, node_id: str) -> str:
        node = self.nodes.get(node_id)
        if node is None or node.removed or node.kind != "directory":
            raise KeyError("synthetic directory not found")
        self.generation += 1
        replacement = VirtualNode(
            self._new_id(),
            "directory",
            node.name,
            node.parent_id,
            self.generation,
            permissions=node.permissions,
            device_id=node.device_id,
            inode=self._new_inode(),
            owner_uid=node.owner_uid,
            owner_gid=node.owner_gid,
            mode=node.mode,
        )
        self.nodes[replacement.node_id] = replacement
        parent = self.nodes.get(node.parent_id) if node.parent_id else None
        if parent is not None:
            parent.children[node.name] = replacement.node_id
        self._mark_subtree_removed(node)
        return replacement.node_id

    def _mark_subtree_removed(self, node: VirtualNode) -> None:
        stack = [node]
        seen: set[str] = set()
        while stack:
            current = stack.pop()
            if current.node_id in seen:
                continue
            seen.add(current.node_id)
            children = list(current.children.values())
            current.children.clear()
            current.removed = True
            for child_id in children:
                child = self.nodes.get(child_id)
                if child is not None and not child.removed:
                    stack.append(child)

    def remove_node(self, node_id: str) -> None:
        node = self.nodes.get(node_id)
        if node is None or node.removed:
            raise KeyError("synthetic node not found")
        if node.parent_id:
            parent = self.nodes.get(node.parent_id)
            if parent is not None:
                parent.children.pop(node.name, None)
        self._mark_subtree_removed(node)

    def set_permission(self, node_id: str, permissions: str) -> None:
        node = self.nodes.get(node_id)
        if node is None or node.removed:
            raise KeyError("synthetic node not found")
        node.permissions = permissions
