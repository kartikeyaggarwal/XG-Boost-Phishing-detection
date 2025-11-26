# Phishing Detection (XGBoost-Based)

A lightweight ML-powered phishing detection system focused on **Domain analysis**. Using the **XGBoost** algorithm, the model detects malicious domains by analyzing lexical and structural URL features and whois and tls records. Its efficient design ensures **fast, real-time predictions**, making it suitable for security tools, proxies, and  gateways.

---

## 🚀 Features
- 🔍 **Domain phishing detection**   
- ⚡ **Lightweight & fast** — ideal for real-time inference  
- 🎯 **XGBoost model** with high accuracy and low false positives  
- 📊 **Confusion matrices & feature importance visuals** included  
- 🧠 **Pretrained model (.joblib)** for immediate use  


– **final confusion matrix**
![final confusion matrix](/model_artifacts/final_cm.png)
  
– **intermediate model matrices** 
![gatekeeper_cm](/model_artifacts/gatekeeper_cm.png)
![malice_cm](/model_artifacts/gatekeeper_cm.png)
– **feature importance plots**  
![gatekeeper_fi](/model_artifacts/gatekeeper_fi.png)
![malice_fi](/model_artifacts/malice_fi.png)

These visuals help understand model behavior and key features influencing decisions.

---

## 🧠 Model

The system uses a tuned **XGBoost classifier**, trained on URL-based features such as:
- URL length  
- Special character patterns  
- Token entropy  
- TLD and subdomain structure  
etc..

