FROM python:3.11-slim

RUN pip install flask

COPY app.py /app/app.py

WORKDIR /app

CMD ["flask", "run", "--host=0.0.0.0", "--port=5000"]