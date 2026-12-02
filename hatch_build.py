"""Hatch build hook to bundle runtime scripts in non-editable wheels."""

from pathlib import Path
from hatchling.builders.hooks.plugin.interface import BuildHookInterface


class RuntimeFilesHook(BuildHookInterface):
    def initialize(self, version, build_data):
        if version != "standard":
            return
        root = Path(self.root)
        force_include = build_data.setdefault("force_include", {})
        patterns = (
            ("devkit", "*.py"),
            ("devkit", "*.json"),
            ("profile", "*.py"),
            ("razor", "*.py"),
            ("razor", "*.json"),
        )
        for directory, pattern in patterns:
            for path in sorted((root / directory).glob(pattern)):
                rel = path.relative_to(root).as_posix()
                force_include[str(path)] = f"vita_devkit_tools/_runtime/{rel}"
        stage = root / "devkit" / "vpk_promoter" / "stage.py"
        if stage.is_file():
            force_include[str(stage)] = "vita_devkit_tools/_runtime/devkit/vpk_promoter/stage.py"
