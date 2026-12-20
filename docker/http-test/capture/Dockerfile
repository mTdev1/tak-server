FROM python:3.12-alpine

RUN apk add --no-cache tcpdump tshark iproute2

WORKDIR /app
COPY entrypoint.sh summarize.py ./
RUN chmod +x entrypoint.sh

ENTRYPOINT ["/app/entrypoint.sh"]
CMD ["capture"]
