FROM python:3.12-slim
WORKDIR /opt/koral
COPY . .
RUN pip install --no-cache-dir '.[enterprise]'
USER 10001:10001
EXPOSE 8443
ENTRYPOINT ["koral-server"]
