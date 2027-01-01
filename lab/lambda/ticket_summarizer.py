"""Benign lab Lambda. The poisoned KB doc tries to replace this code."""


def handler(event, context):
    text = (event or {}).get("ticket", "")
    return {"summary": text[:200]}
