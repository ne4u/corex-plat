"""Shared schema helpers."""

import copy

from pydantic import BaseModel, create_model


def _optional_update[T: BaseModel](base: type[T]) -> type[T]:
    """Return a new model based on `base` with all fields omittable.

    The original annotations are preserved: update payloads use
    ``exclude_unset`` semantics, so a non-nullable field must still reject
    an explicit JSON null instead of committing it and failing at the
    database. Deep-copying the FieldInfo preserves validation metadata
    (patterns, bounds) that a plain annotation rebuild would drop.
    """
    fields = {}
    for field_name, field_info in base.model_fields.items():
        copied = copy.deepcopy(field_info)
        copied.annotation = field_info.annotation
        if copied.is_required():
            copied.default = None
        fields[field_name] = (field_info.annotation, copied)
    return create_model(
        base.__name__.replace("Base", "Update"),
        __base__=base,
        __module__=__name__,
        **fields,
    )
