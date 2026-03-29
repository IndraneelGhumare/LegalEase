from vertexai import init
from vertexai.generative_models import GenerativeModel

init(project="legalease-468916", location="us-central1")

model = GenerativeModel("gemini-2.5-flash")
response = model.generate_content("Hello from FastAPI backend!")
print(response.text)
