FROM python:3.12-slim

WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# Install requirements
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application source code
COPY . .

# Initialize schema and seed demo data
RUN python manage.py migrate && python manage.py seed_demo

EXPOSE 8000

CMD ["python", "manage.py", "runserver", "8000"]
