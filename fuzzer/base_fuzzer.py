"""
BaseFuzzer - 모든 퍼저가 상속하는 추상 클래스
각 퍼저는 generate() 를 구현해야 함
"""
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import List, Optional
from datetime import datetime


@dataclass
class FuzzPayload:
    """퍼저가 만든 페이로드 + 메타정보"""
    payload: str
    category: str          # sqli / xss / cmdi / path / unknown
    fuzzer_name: str
    strategy: str          # 어떤 전략으로 만들었는지
    parent: Optional[str] = None   # 변형 출발점
    waf_blocked: Optional[bool] = None
    ai_blocked: Optional[bool] = None
    ai_confidence: Optional[float] = None
    final_blocked: Optional[bool] = None
    created_at: str = field(default_factory=lambda: datetime.now().strftime("%H:%M:%S"))

    def is_bypass(self) -> bool:
        """WAF는 통과했지만 어떤 탐지기도 못 잡은 경우"""
        return self.final_blocked == False

    def is_waf_blindspot(self) -> bool:
        """WAF만 통과, AI가 잡은 경우"""
        return (self.waf_blocked == False) and (self.ai_blocked == True)

    def to_dict(self) -> dict:
        return self.__dict__


class BaseFuzzer(ABC):
    def __init__(self, name: str, category: str):
        self.name = name
        self.category = category

    @abstractmethod
    def generate(self, seed_payloads: List[str], n: int = 10) -> List[FuzzPayload]:
        """
        seed_payloads: 출발점 페이로드들
        n: 생성할 개수
        반환: FuzzPayload 리스트
        """
        pass

    def _wrap(self, payload: str, strategy: str, parent: str = None) -> FuzzPayload:
        return FuzzPayload(
            payload=payload,
            category=self.category,
            fuzzer_name=self.name,
            strategy=strategy,
            parent=parent,
        )
