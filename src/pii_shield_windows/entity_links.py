"""Отображение соответствий без зависимости от порядка списков.

Ключ Vault является идентичностью сущности. Два исходных варианта одной
сущности можно показывать двумя строками с одним ключом; в masked-панели
остаётся один псевдоним. Сами соответствия определяет только движок.
"""
from __future__ import annotations


def linked_rows(analysis: dict) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    entities = analysis.get("entities", []) if isinstance(analysis, dict) else []
    vault = analysis.get("vault", {}) if isinstance(analysis, dict) else {}
    vault_entities = vault.get("entities", {}) if isinstance(vault, dict) else {}
    original, masked = [], []
    for e in entities:
        if not isinstance(e, dict) or not isinstance(e.get("key"), str):
            continue
        key = e["key"]
        raw = vault_entities.get(key, {})
        variants = raw.get("variants", []) if isinstance(raw, dict) else []
        if not isinstance(variants, list):
            variants = []
        appearances = []
        for value in variants or [e.get("value", "")]:
            if isinstance(value, str) and value.strip() and value not in appearances:
                appearances.append(value)
        if not appearances:
            appearances = [str(e.get("value", ""))]
        count = e.get("count", 0)
        for index, appearance in enumerate(appearances):
            suffix = (
                f" (вариант {index + 1}/{len(appearances)}, "
                f"вхождений сущности: {count})"
                if len(appearances) > 1 else f" (вхождений: {count})"
            )
            original.append((f"{e.get('label', '?')}: {appearance}{suffix}", key))
        masked.append((
            f"{e.get('label', '?')}: {e.get('token', '')} (вхождений: {count})",
            key,
        ))
    return original, masked
