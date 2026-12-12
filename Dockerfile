FROM python:3.12-slim
WORKDIR /app
COPY . .
RUN python3 -m unittest discover -s tests -v
CMD ["python3", "-m", "unittest", "discover", "-s", "tests", "-v"]
