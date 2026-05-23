from dotenv import load_dotenv
import os
from groq import Groq

load_dotenv()

client = Groq(
    api_key=os.getenv("GROQ_API_KEY")
)

def forecast_future_attack(prediction, confidence, input_data):
    try:

        prompt = f"""
Cybersecurity Threat Forecast

Prediction: {prediction}
Confidence: {confidence}%

Network Data: {input_data}

Forecast future cyber attack risk,
attack vector and time window.
"""

        completion = client.chat.completions.create(
            model="llama-3.1-8b-instant",
            messages=[
                {"role": "user", "content": prompt}
            ]
        )

        return completion.choices[0].message.content

    except Exception as e:
        print("Groq Error:", str(e))
        return "⚠️ Forecast unavailable (Groq API error)."