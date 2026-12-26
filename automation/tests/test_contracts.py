"""Independent boundary checks for the shared JSON decoder."""

import json
import unittest
from unittest.mock import patch

from boxferry_ci import provider_probe_source
from boxferry_ci.contracts import MAX_JSON_DEPTH, BoundedJSONDecoder


class BoundedJSONTests(unittest.TestCase):
    def test_decodes_strings_and_nested_containers_in_standard_encodings(self) -> None:
        token = '漢字🚀 " \\ [ ] { }' * (MAX_JSON_DEPTH + 1)
        quoted = json.dumps(token, ensure_ascii=False)
        depth = MAX_JSON_DEPTH - 40
        documents = (
            "[" * depth + quoted + "]" * depth,
            '{"entry":' * depth + quoted + "}" * depth,
        )
        for document, array in zip(documents, (True, False), strict=True):
            for encoding in (
                "utf-8",
                "utf-8-sig",
                "utf-16",
                "utf-16-le",
                "utf-16-be",
                "utf-32",
                "utf-32-le",
                "utf-32-be",
            ):
                with self.subTest(encoding=encoding, array=array):
                    value = json.loads(document.encode(encoding), cls=BoundedJSONDecoder)
                    for _ in range(depth):
                        value = value[0 if array else "entry"]
                    self.assertEqual(value, token)

    def test_exact_depth_bound_precedes_standard_parser(self) -> None:
        for opening, closing in (("[", "]"), ('{"entry":', "}")):
            with self.subTest(opening=opening):
                allowed = opening * MAX_JSON_DEPTH + "null" + closing * MAX_JSON_DEPTH
                refused = opening + allowed + closing
                with patch.object(
                    json.JSONDecoder, "raw_decode", return_value=(None, len(allowed))
                ) as decode:
                    self.assertIsNone(json.loads(allowed, cls=BoundedJSONDecoder))
                    self.assertEqual(decode.call_count, 1)
                    with self.assertRaisesRegex(RecursionError, "nesting depth"):
                        json.loads(refused, cls=BoundedJSONDecoder)
                    self.assertEqual(decode.call_count, 1)

    def test_leaves_non_depth_errors_to_the_standard_parser_and_hooks(self) -> None:
        with self.assertRaises(json.JSONDecodeError):
            json.loads(b'{"entry":[}', cls=BoundedJSONDecoder)
        with self.assertRaises(UnicodeDecodeError):
            json.loads(b'{"entry":"\xff"}', cls=BoundedJSONDecoder)

        def reject_duplicates(pairs: list[tuple[str, int]]) -> dict[str, int]:
            result = dict(pairs)
            if len(result) != len(pairs):
                raise ValueError("duplicate key")
            return result

        with self.assertRaisesRegex(ValueError, "duplicate key"):
            json.loads(
                b'{"entry":1,"entry":2}',
                cls=BoundedJSONDecoder,
                object_pairs_hook=reject_duplicates,
            )

    def test_manual_provider_descriptor_covers_the_imported_decoder(self) -> None:
        self.assertIn("automation/src/boxferry_ci/contracts.py", provider_probe_source.PACKAGE)
