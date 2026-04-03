import importlib.util
import sys
from pathlib import Path
from tools.base_tool import BaseTool


# Mặc định
from tools.amass_tool import AmassTool
from tools.subfinder_tool import SubfinderTool
from tools.katana_tool import KatanaTool
from tools.httpx_tool import HttpxTool
from tools.ffuf_tool import FfufPathTool
from tools.dnsx_tool import DnsxTool
from tools.massdns_tool import MassdnsTool
from tools.nmap import NmapTool


_default_tools = {
    "amass": AmassTool,
    "subfinder": SubfinderTool,
    "katana": KatanaTool,
    "httpx": HttpxTool,
    "dnsx": DnsxTool,
    "massdns": MassdnsTool,
    "nmap": NmapTool,
}


_user_tools: dict[str, type[BaseTool]] = {}


def register_tool(name: str, cls: type[BaseTool]):
    _user_tools[name] = cls


def get_tool(name: str) -> BaseTool:
    return (_user_tools.get(name) or _default_tools[name])()


def get_available_tool_names() -> list[str]:
    return list(_default_tools.keys())


def load_custom_tool(path: str) -> str:
    module_name = Path(path).stem
    spec = importlib.util.spec_from_file_location(module_name, path)
    if not spec or not spec.loader:
        raise ImportError(f"Không thể load module từ {path}")


    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)


    for attr_name in dir(module):
        attr = getattr(module, attr_name)
        if isinstance(attr, type) and issubclass(attr, BaseTool) and attr is not BaseTool:
            if hasattr(attr, "tool_name"):
                tool_key = attr.tool_name.strip().lower()
                register_tool(tool_key, attr)
                print(f"[✓] Tool '{tool_key}' đã được thay thế bằng '{attr.__name__}' từ {path}")
                return tool_key
            else:
                raise ValueError(f"Tool trong file '{path}' chưa có thuộc tính 'tool_name'.")
    raise ValueError(f"Không tìm thấy class kế thừa BaseTool trong {path}")