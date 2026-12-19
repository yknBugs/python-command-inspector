"""Which of many known strings occur in a text, in time linear in the text.

Searching each string in turn costs the text's length once per string: a
file of 20000 secrets, copied ten times, would be searched 20000 times for
every copy. :class:`Needles` is an Aho-Corasick automaton: one pass over the
text finds every string, overlapping ones too.
"""
from __future__ import annotations

from collections import deque

#: Up to this many strings, ``in`` (at C speed) is cheaper than the automaton.
_FEW = 32
#: Texts whose answer is remembered until a string is added.
_REMEMBERED = 256


class Needles:
    """A growing set of strings, and the search for them."""

    def __init__(self) -> None:
        self.words: list[str] = []
        self._known: set[str] = set()
        self._goto: list[dict[str, int]] = [{}]
        self._word: list[str | None] = [None]
        self._fail: list[int] = [0]
        self._output: list[int] = [0]     # the nearest node by failure links that ends a word (0: none)
        self._built = True
        self._cache: dict[str, frozenset[str]] = {}

    def __len__(self) -> int:
        return len(self.words)

    def add(self, word: str) -> None:
        if not word or word in self._known:
            return
        self._known.add(word)
        self.words.append(word)
        node = 0
        for ch in word:
            following = self._goto[node].get(ch)
            if following is None:
                following = len(self._goto)
                self._goto[node][ch] = following
                self._goto.append({})
                self._word.append(None)
                self._fail.append(0)
                self._output.append(0)
            node = following
        self._word[node] = word
        self._built = False
        self._cache.clear()

    def _build(self) -> None:
        goto, fail, output, word = self._goto, self._fail, self._output, self._word
        queue = deque()
        for child in goto[0].values():
            fail[child], output[child] = 0, 0
            queue.append(child)
        while queue:
            node = queue.popleft()
            for ch, child in goto[node].items():
                state = fail[node]
                while state and ch not in goto[state]:
                    state = fail[state]
                link = goto[state].get(ch, 0)
                fail[child] = link if link != child else 0
                output[child] = fail[child] if word[fail[child]] is not None else output[fail[child]]
                queue.append(child)
        self._built = True

    def found_in(self, text: str) -> frozenset[str]:
        """The strings that occur in ``text``."""
        if not self.words or not text:
            return frozenset()
        cached = self._cache.get(text)
        if cached is not None:
            return cached
        if len(self.words) <= _FEW:
            result = frozenset(w for w in self.words if w in text)
        else:
            result = self._scan(text)
        if len(self._cache) >= _REMEMBERED:
            self._cache.clear()
        self._cache[text] = result
        return result

    def _scan(self, text: str) -> frozenset[str]:
        if not self._built:
            self._build()
        goto, fail, output, word = self._goto, self._fail, self._output, self._word
        reached: set[int] = set()
        node = 0
        for ch in text:
            while node and ch not in goto[node]:
                node = fail[node]
            node = goto[node].get(ch, 0)
            if node:
                reached.add(node)
        found: set[str] = set()
        done: set[int] = set()
        for node in reached:
            while node and node not in done:
                done.add(node)
                if word[node] is not None:
                    found.add(word[node])       # type: ignore[arg-type]
                node = output[node]
        return frozenset(found)
