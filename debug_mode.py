import joblib
import numpy as np
from feature import FeatureExtraction

# Load the model
try:
    gbc = joblib.load("pickle\model.pkl")
    print("✓ Model loaded successfully!")
    print(f"Model classes: {gbc.classes_}")
except Exception as e:
    print(f"✗ Error loading model: {e}")
    exit()

# Test URLs
test_urls = [
    "https://www.google.com",
    "https://www.github.com", 
    "https://www.python.org",
    "https://www.facebook.com"
]

print("\n" + "="*60)
print("DEBUGGING PREDICTIONS")
print("="*60)

for url in test_urls:
    print(f"\n🔍 Testing: {url}")
    print("-" * 40)
    
    try:
        # Extract features
        obj = FeatureExtraction(url)
        features = obj.getFeaturesList()
        x = np.array(features).reshape(1, 30)
        
        print(f"Features extracted: {len(features)}")
        print(f"Feature values: {features}")
        
        # Make prediction
        y_pred = gbc.predict(x)[0]
        y_proba = gbc.predict_proba(x)[0]
        
        print(f"🎯 Prediction: {y_pred}")
        print(f"📊 Probabilities: {y_proba}")
        
        if hasattr(gbc, 'classes_'):
            if len(gbc.classes_) == 2:
                prob_phishing = y_proba[0]
                prob_safe = y_proba[1]
                print(f"🔢 Class 0 ({gbc.classes_[0]}): {prob_phishing:.3f}")
                print(f"🔢 Class 1 ({gbc.classes_[1]}): {prob_safe:.3f}")
                
                if y_pred == 1:
                    print("✅ RESULT: SAFE")
                else:
                    print("🚫 RESULT: PHISHING")
            else:
                print(f"Unexpected number of classes: {gbc.classes_}")
        
    except Exception as e:
        print(f"❌ Error: {e}")

print("\n" + "="*60)
print("FEATURE ANALYSIS")
print("="*60)

# Let's also check what a "good" feature set looks like
print("\nWhat features indicate a SAFE website:")
print("1 = Good, 0 = Bad")
print("UsingIP: 1 (not using IP)")
print("longUrl: 1 (short URL)")
print("shortUrl: 1 (not short URL)")
print("symbol: 1 (no @ symbol)")
print("Https: 1 (uses HTTPS)")
print("... etc")