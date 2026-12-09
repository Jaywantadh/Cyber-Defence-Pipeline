"""Export the FastAPI OpenAPI schema to stdout (used to generate docs/openapi.json)."""

import json
from api.main import create_app
from api.settings import Settings


def build_openapi_json() -> str:
    dummy_settings = Settings(
        admin_username="admin",
        admin_password="ExportOnlyStrongPassword!123",
        jwt_secret="export-only-secret",
    )
    app = create_app(settings_override=dummy_settings, models_override={})
    return json.dumps(app.openapi(), indent=2, sort_keys=True)


if __name__ == "__main__":
    print(build_openapi_json())
