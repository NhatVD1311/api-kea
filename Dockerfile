FROM python:3.10-slim
WORKDIR /kea
COPY . .
RUN pip install -r requirements.txt
CMD ["python", "run.py"]
