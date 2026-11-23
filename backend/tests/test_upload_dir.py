import os
import tempfile
import unittest
from unittest import mock

from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.database import get_db
from app.main import app
from app.routers import upload


async def _no_db():
    yield None


class UploadDirTests(unittest.TestCase):
    def test_missing_upload_dir_is_created_and_file_cleaned_up(self):
        seen = {}

        async def fake_run_analysis(file_path):
            seen["path"] = file_path
            seen["existed"] = os.path.exists(file_path)
            # Stop before scoring/DB; we only care that the write succeeded.
            raise HTTPException(418, "stop")

        with tempfile.TemporaryDirectory() as tmp:
            missing = os.path.join(tmp, "uploads")
            app.dependency_overrides[get_db] = _no_db
            try:
                with mock.patch.object(upload, "UPLOAD_DIR", missing), \
                        mock.patch.object(upload, "run_analysis", fake_run_analysis):
                    client = TestClient(app)
                    response = client.post(
                        "/api/analyze",
                        files={"file": ("sample.py", b"print('hi')")},
                    )
            finally:
                app.dependency_overrides.pop(get_db, None)

            self.assertEqual(response.status_code, 418)
            self.assertTrue(os.path.isdir(missing))
            self.assertTrue(seen["existed"])
            self.assertTrue(seen["path"].startswith(missing))
            self.assertFalse(os.path.exists(seen["path"]))


if __name__ == "__main__":
    unittest.main()
