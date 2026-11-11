from harness import hook

AGENT_TARGET_DEFAULT = hook("call", {"fn": "agent_target_default", "value": ""})["result"]
