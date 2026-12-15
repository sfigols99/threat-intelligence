"""Validation patterns shared by request schemas."""

# A CPE vendor, product or target-software component: no whitespace or control characters.
CPE_COMPONENT_PATTERN = r"^[^\s\x00-\x1f\x7f]{1,255}$"
