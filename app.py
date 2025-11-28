from flask import Flask, request, render_template
import numpy as np
import joblib
import warnings
warnings.filterwarnings('ignore')
from feature import FeatureExtraction

app = Flask(__name__)

# Load the model with joblib
try:
    gbc = joblib.load("pickle/model.pkl")
    print("Model loaded successfully with joblib!")
except Exception as e:
    print(f"Error loading model: {e}")
    gbc = None

@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        url = request.form["url"]
        
        if gbc is None:
            return render_template('index.html', 
                                 error_message="Model not loaded properly.",
                                 url=url)
        
        try:
            obj = FeatureExtraction(url)
            features = obj.getFeaturesList()
            x = np.array(features).reshape(1, 30)
            
            # Make prediction
            y_pred = gbc.predict(x)[0]
            y_proba = gbc.predict_proba(x)[0]
            
            # DEBUG: Print to console
            print(f"URL: {url}")
            print(f"Prediction: {y_pred}")
            print(f"Probabilities: {y_proba}")
            
            # CORRECT: Since classes are [0, 1] where 0=phishing, 1=safe
            # y_proba[0] = probability of class 0 (phishing)
            # y_proba[1] = probability of class 1 (safe)
            prob_phishing = y_proba[0]
            prob_safe = y_proba[1]
            
            print(f"Probability phishing: {prob_phishing:.3f}")
            print(f"Probability safe: {prob_safe:.3f}")
            
            # Prepare result - FIXED LOGIC
            if y_pred == 1:  # Safe
                result = {
                    'type': 'safe',
                    'message': f"This website is {prob_safe*100:.2f}% safe to use",
                    'safety_percentage': prob_safe * 100,
                    'risk_percentage': prob_phishing * 100
                }
            else:  # Phishing (y_pred == 0)
                result = {
                    'type': 'phishing', 
                    'message': f"Warning: This website is {prob_phishing*100:.2f}% likely to be phishing",
                    'safety_percentage': prob_safe * 100,
                    'risk_percentage': prob_phishing * 100
                }
            
            print(f"Final result: {result}")
            return render_template('index.html', result=result, url=url)
            
        except Exception as e:
            error_msg = f"Error analyzing URL: {str(e)}"
            print(f"Error: {e}")
            return render_template('index.html', 
                                 error_message=error_msg, 
                                 url=url)
    
    return render_template("index.html")

if __name__ == "__main__":
    app.run(debug=True)