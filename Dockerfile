FROM python:3.11-slim
WORKDIR /app
COPY app.py .
ENV SECUREOPS_HOST=0.0.0.0
EXPOSE 8765
CMD ["python3","app.py"]
