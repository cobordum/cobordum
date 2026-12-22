# Test driver only. It shares the schema-checking HTTP client in review/.
FROM python:3.14-alpine@sha256:9d944bbbe74e157fd2489f44c5217fdf29c5edde90a11f1a99626570ae0ce193
WORKDIR /e2e
COPY review/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --disable-pip-version-check -r /tmp/requirements.txt
COPY api/openapi/openapi.yaml api/openapi/openapi.yaml
COPY review review
COPY e2e/suite e2e/suite
USER 65532:65532
ENTRYPOINT ["python", "-u", "-m", "e2e.suite"]
