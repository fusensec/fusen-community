from shared.image_ref import normalize_image_ref


def test_plain_ref_unchanged():
    assert normalize_image_ref("redis:7-alpine") == "redis:7-alpine"
    assert normalize_image_ref("ghcr.io/org/app:v1") == "ghcr.io/org/app:v1"


def test_tar_path_unchanged():
    assert normalize_image_ref("/app/data/image.tar") == "/app/data/image.tar"


def test_docker_scheme():
    assert normalize_image_ref("docker://nginx:latest") == "nginx:latest"


def test_registry_url():
    assert normalize_image_ref("https://ghcr.io/org/app:v1") == "ghcr.io/org/app:v1"
    assert normalize_image_ref("https://quay.io/org/img:tag") == "quay.io/org/img:tag"


def test_docker_hub_urls():
    assert normalize_image_ref("https://hub.docker.com/r/library/nginx") == "library/nginx"
    assert normalize_image_ref("https://hub.docker.com/_/nginx") == "nginx"
    assert normalize_image_ref(
        "https://hub.docker.com/r/library/nginx?tag=1.25"
    ) == "library/nginx:1.25"


def test_invalid_urls():
    import pytest
    for bad in ("", "https://", "https://example.com/", "docker://"):
        try:
            normalize_image_ref(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"expected ValueError for {bad!r}")
