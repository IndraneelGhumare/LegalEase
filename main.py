from fastapi import FastAPI, Request
from vertexai import init
from vertexai.generative_models import GenerativeModel
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from presidio_anonymizer import AnonymizerEngine, OperatorConfig
from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer


app = FastAPI()

#vertex
init(
    project="legalease-468916",
    location="us-central1"
)

model = GenerativeModel("gemini-2.5-flash")
# Allow your frontend URL

origins = [
    "http://127.0.0.1:7000",
    "http://localhost:7000"
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class Msg(BaseModel):
    sender: str
    message: str

@app.post("/api/json")
async def receive_message(payload: Msg):
    # Print the whole object
    print("✅ Received payload:", payload)
    
    # Print only the sender and message individually
    print("Sender:", payload.sender)
    print("Message:", payload.message)
    text_to_anonymize = payload.message
    

    # -------------------- CUSTOM ENTITY PATTERNS --------------------
    aadhar_pattern = Pattern(
        name='aadhar_pattern',
        regex=r"\b[2-9]{1}[0-9]{3}\s?[0-9]{4}\s?[0-9]{4}\b",
        score=0.85,
    )
    pan_pattern = Pattern(
        name="pan_pattern",
        regex=r"\b[A-Z]{5}[0-9]{4}[A-Z]{1}\b",
        score=0.9,
    )
    pincode_pattern = Pattern(
        name="pincode_pattern",
        regex=r"\b[1-9][0-9]{5}\b",
        score=0.75,
    )
    ifsc_pattern = Pattern(
        name="ifsc_pattern",
        regex=r"\b[A-Z]{4}0[A-Z0-9]{6}\b",
        score=0.9,
    )
    bank_account_pattern = Pattern(
        name="bank_account_pattern",
        regex=r"(?i)(?:acct|account|a/c|acc)[^\d]{0,5}(\d{9,18})",
        score=0.8,  # safer than plain 9–18 digit match
    )
    upi_pattern = Pattern(
        name="upi_pattern",
        regex=r"\b[a-zA-Z0-9.\-_]{2,50}@[a-zA-Z]{2,15}\b",
        score=0.9,
    )
    gstin_pattern = Pattern(
        name="gstin_pattern",
        regex=r"\b[0-3][0-9][A-Z]{5}[0-9]{4}[A-Z]{1}[1-9A-Z]{1}Z[0-9A-Z]{1}\b",
        score=0.9,
    )
    address_pattern = Pattern(
        name="indian_address_pattern",
        regex=r"\b(?:Flat|House|H\.No\.|Plot|Building|Tower|Street|St\.|Road|Rd\.|Lane|Colony|Nagar|Layout|Vihar|Village|Taluka|Tehsil|District|State|Near|Opposite)\s+[A-Za-z0-9\s,.-]{5,100}\b",
        score=0.55,  # kept low due to variability
    )

    # -------------------- PATTERN RECOGNIZERS --------------------
    aadhar_recognizer = PatternRecognizer(
        supported_entity="IN_AADHAAR_NUMBER",
        patterns=[aadhar_pattern],
        context=["aadhaar", "uidai", "identity"]
    )
    pan_recognizer = PatternRecognizer(
        supported_entity="IN_PAN_NUMBER",
        patterns=[pan_pattern],
        context=["pan", "income tax", "ITR", "PAN"]
    )
    pincode_recognizer = PatternRecognizer(
        supported_entity="IN_PINCODE",
        patterns=[pincode_pattern],
        context=["pincode", "postal", "zip", "address"]
    )
    ifsc_recognizer = PatternRecognizer(
        supported_entity="IN_IFSC_CODE",
        patterns=[ifsc_pattern],
        context=["ifsc", "bank", "branch", "payment"]
    )   
    bank_account_recognizer = PatternRecognizer(
        supported_entity="IN_BANK_ACCOUNT",
        patterns=[bank_account_pattern],
        context=["account", "ac", "a/c", "bank"]
    )
    upi_recognizer = PatternRecognizer(
        supported_entity="IN_UPI_ID",
        patterns=[upi_pattern],
        context=["upi", "payment", "paytm", "gpay", "phonepe", "bhim"]
    )
    gstin_recognizer = PatternRecognizer(
        supported_entity="IN_GSTIN",
        patterns=[gstin_pattern],
        context=["gst", "gstin", "tax", "goods", "services"]
    )   
    indian_address_recognizer = PatternRecognizer(
        supported_entity="IN_ADDRESS",
        patterns=[address_pattern],
        context=[
            "address", "residence", "location", "flat", "apartment", 
            "building", "street", "road", "colony", "nagar", "pincode", "landmark"
        ],
    )

    # -------------------- ENGINE SETUP --------------------
    analyzer = AnalyzerEngine()
    analyzer.registry.add_recognizer(aadhar_recognizer)
    analyzer.registry.add_recognizer(pan_recognizer)
    analyzer.registry.add_recognizer(pincode_recognizer)
    analyzer.registry.add_recognizer(ifsc_recognizer)
    analyzer.registry.add_recognizer(bank_account_recognizer)
    analyzer.registry.add_recognizer(upi_recognizer)
    analyzer.registry.add_recognizer(gstin_recognizer)
    analyzer.registry.add_recognizer(indian_address_recognizer)

    anonymizer = AnonymizerEngine()
    if not text_to_anonymize:
        return{"error": "NO Message provided"}
    # -------------------- ANALYZE --------------------
    results = analyzer.analyze(
        text=text_to_anonymize,
        entities=["PERSON", "PHONE_NUMBER", "EMAIL_ADDRESS", "ADDRESS",
                "IN_AADHAAR_NUMBER", "CREDIT_CARD", "IN_PAN_NUMBER",
                "IN_PINCODE", "IN_IFSC_CODE", "IN_BANK_ACCOUNT",
                "IN_UPI_ID", "IN_GSTIN", "IN_ADDRESS"],
        language="en"
    )

    # -------------------- ANONYMIZATION RULES --------------------
    operators = {
        "PERSON": OperatorConfig("replace", {"new_value": "Anonymus"}),
        "PHONE_NUMBER": OperatorConfig("replace", {"new_value": "9999999999"}),
        "EMAIL_ADDRESS": OperatorConfig("replace", {"new_value": "anonymusmail@gmail.com"}),
        "IN_AADHAAR_NUMBER": OperatorConfig("replace", {"new_value": "9999 8888 7777"}),
        "CREDIT_CARD": OperatorConfig("replace", {"new_value": "9999 8888 7777 6666"}),
        "IN_PAN_NUMBER": OperatorConfig("replace", {"new_value": "ABCDE1234F"}),
        "IN_PINCODE": OperatorConfig("replace", {"new_value": "666666"}),
        "IN_IFSC_CODE": OperatorConfig("replace", {"new_value": "IFSCIFSCIFS"}),
        "IN_BANK_ACCOUNT": OperatorConfig("replace", {"new_value": "ACCOUNTNUMBER"}),
        "IN_UPI_ID": OperatorConfig("replace", {"new_value": "lmao@oksbi"}),
        "IN_GSTIN": OperatorConfig("replace", {"new_value": "GST12345678910121"}),
        "IN_ADDRESS": OperatorConfig("replace", {"new_value": "India"})
    }

    # -------------------- ANONYMIZE --------------------
    anonymized_text = anonymizer.anonymize(
        text=text_to_anonymize,
        analyzer_results=results,
        operators=operators
    )
    try:
        response = model.generate_content(anonymized_text.text)
        ai_output = response.text
    except Exception as e:
        print("⚠️ Vertex AI error:", str(e))
        ai_output = "Vertex AI request failed"
    print("--------- ORIGINAL ---------")
    print(text_to_anonymize)
    print("\n--------- ANONYMIZED ---------")
    print(anonymized_text.text)
    print (ai_output)
    

    return {"ok": True, 
            "received": payload.dict(),
            "ai_response": ai_output}
