from abc import ABC, abstractmethod
from tool_data_input import ToolInput
from tool_data_output import ToolDataOutputScan, ToolDataOutputAttack

class BaseTool(ABC):
    @abstractmethod
    def run(self, inp: ToolInput) -> ToolDataOutputScan | ToolDataOutputAttack:
        pass

    @abstractmethod
    def name(self) -> str:
        pass
