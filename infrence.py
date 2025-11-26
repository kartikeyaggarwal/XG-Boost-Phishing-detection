import pandas as pd
import numpy as np
import joblib
import argparse
from collections import Counter
import math
from urllib.parse import urlparse
import warnings
import re
import whois
import ssl
import socket
from datetime import datetime, timezone
import uuid
import dns.resolver
from concurrent.futures import ThreadPoolExecutor, as_completed
from tqdm import tqdm
import time
import os

# --- Configuration ---
warnings.filterwarnings('ignore')
ARTIFACTS_DIR = 'model_artifacts'
APPLICATION_ID = 'AIGR-497532'
MAX_THREADS = 75
REQUEST_DELAY = 0.05
BATCH_SIZE = 1000 
# --- Utility Functions ---
def clean_domain(domain):
    """Standardizes domain format."""
    if not isinstance(domain, str): return ""
    if '@' in domain: domain = domain.split('@')[-1]
    if domain.startswith(('http://', 'https://')): domain = urlparse(domain).netloc
    return domain.split('/')[0].strip().lower()

# --- 1. Load All Saved Artifacts ---
def load_artifacts():
    """Loads all necessary model components from disk."""
    try:
        components = {
            'preprocessor_gate': joblib.load(f'{ARTIFACTS_DIR}/preprocessor_gate.joblib'),
            'gatekeeper_model': joblib.load(f'{ARTIFACTS_DIR}/gatekeeper_model.joblib'),
            'le_gate': joblib.load(f'{ARTIFACTS_DIR}/label_encoder_gate.joblib'),
            'preprocessor_malice': joblib.load(f'{ARTIFACTS_DIR}/preprocessor_malice.joblib'),
            'malice_model': joblib.load(f'{ARTIFACTS_DIR}/malice_model.joblib'),
            'le_malice': joblib.load(f'{ARTIFACTS_DIR}/label_encoder_malice.joblib')
        }
        print("✓ All components loaded successfully.")
        return components
    except FileNotFoundError as e:
        print(f"Error: Could not find a required model file. {e}")
        exit()

# --- 2. Live Data Enrichment Functions ---
def get_whois_data(domain):
    try:
        w = whois.whois(domain)
        if not w.creation_date:
            return {'domain_age_days': 0, 'domain_lifespan_days': 365, 'registrar': w.registrar or 'unknown_whois', 'creation_date_str': 'N/A', 'registrant_name': 'N/A', 'registrant_country': 'N/A', 'name_servers': 'N/A'}
        creation_date = w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date
        expiration_date = w.expiration_date[0] if isinstance(w.expiration_date, list) else w.expiration_date
        age = (datetime.now(timezone.utc) - creation_date).days
        lifespan = (expiration_date - creation_date).days if expiration_date else 0
        registrar = w.registrar if w.registrar else 'unknown_whois'
        if age < 0: age = 0
        return {'domain_age_days': age, 'domain_lifespan_days': lifespan, 'registrar': registrar, 'creation_date_str': creation_date.strftime('%d-%m-%Y') if creation_date else 'N/A', 'registrant_name': w.name or w.org, 'registrant_country': w.country, 'name_servers': ", ".join(w.name_servers) if w.name_servers else 'N/A'}
    except Exception:
        return {'domain_age_days': 0, 'domain_lifespan_days': 365, 'registrar': 'error_whois', 'creation_date_str': 'N/A', 'registrant_name': 'N/A', 'registrant_country': 'N/A', 'name_servers': 'N/A'}

def get_tls_data(domain):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=3) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                valid_from = datetime.strptime(cert['notBefore'], '%b %d %H:%M:%S %Y %Z')
                valid_to = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                cert_lifespan = (valid_to - valid_from).days
                issuer_dict = dict(x[0] for x in cert.get('issuer', []))
                subject_dict = dict(x[0] for x in cert.get('subject', []))
                subject_cn = subject_dict.get('commonName', '')
                is_mismatch = not (domain == subject_cn or (subject_cn.startswith('*') and domain.endswith(subject_cn[1:])))
                return {'has_tls': True, 'cert_lifespan_days': cert_lifespan, 'issuer': issuer_dict.get('organizationName', 'unknown_issuer'), 'subject': subject_cn, 'tls_subject_mismatch': int(is_mismatch)}
    except Exception:
        return {'has_tls': False, 'cert_lifespan_days': 0, 'issuer': 'no_tls', 'subject': 'no_tls', 'tls_subject_mismatch': 0}

def get_dns_data(domain):
    try:
        ip_addresses = [ip.address for ip in dns.resolver.resolve(domain, 'A')]
        mx_records = [r.exchange.to_text() for r in dns.resolver.resolve(domain, 'MX')]
        ns_records = [r.target.to_text() for r in dns.resolver.resolve(domain, 'NS')]
        return {'Hosting IP': ", ".join(ip_addresses), 'DNS Records (if any)': f"A: {', '.join(ip_addresses)}; MX: {', '.join(mx_records)}; NS: {', '.join(ns_records)}"}
    except Exception:
        return {'Hosting IP': 'N/A', 'DNS Records (if any)': 'DNS lookup failed'}

def process_single_domain(domain):
    time.sleep(REQUEST_DELAY)
    cleaned_domain = clean_domain(domain)
    whois_info = get_whois_data(cleaned_domain)
    tls_info = get_tls_data(cleaned_domain)
    dns_info = get_dns_data(cleaned_domain)
    row = {'Original Domain': domain, 'Domain': cleaned_domain}
    row.update({f'WHOIS.{k}': v for k, v in whois_info.items()})
    row.update({f'TLS.{k}': v for k, v in tls_info.items()})
    row.update(dns_info)
    return row

# --- 3. Feature Engineering ---
def shannon_entropy(s):
    if not s: return 0
    p, lns = Counter(s), float(len(s))
    return -sum(count/lns * math.log(count/lns, 2) for count in p.values())

def feature_engineer_live(df):
    df['domain_hex'] = df['Domain'].apply(lambda x: x.encode('utf-8').hex())
    df['domain_length'] = df['Domain'].apply(len)
    df['subdomain_count'] = df['Domain'].apply(lambda x: x.count('.'))
    df['hyphen_count'] = df['Domain'].apply(lambda x: x.count('-'))
    df['underscore_count'] = df['Domain'].apply(lambda x: x.count('_'))
    df['digit_count'] = df['Domain'].apply(lambda x: sum(c.isdigit() for c in x))
    df['special_char_count'] = df['Domain'].apply(lambda x: len(re.findall(r'[^a-zA-Z0-9.\-]', x)))
    df['domain_entropy'] = df['Domain'].apply(shannon_entropy)
    df['digit_ratio'] = df.apply(lambda row: row['digit_count'] / row['domain_length'] if row['domain_length'] > 0 else 0, axis=1)
    vowels = "aeiou"
    df['vowel_consonant_ratio'] = df['Domain'].apply(
        lambda x: sum(1 for c in x if c in vowels) / (sum(1 for c in x if c.isalpha() and c not in vowels) + 1e-6) if any(c.isalpha() for c in x) else 0
    )
    df['tld'] = df['Domain'].apply(lambda x: x.split('.')[-1])
    df['main_domain_length'] = df['Domain'].apply(lambda x: len(x.split('.')[-2]) if x.count('.') > 0 else len(x))
    suspicious_tlds = {'xyz', 'top', 'club', 'site', 'online', 'live', 'buzz', 'monster', 'icu', 'sbs', 'cyou'}
    df['suspicious_tld'] = df['tld'].apply(lambda x: 1 if x in suspicious_tlds else 0)
    sensitive_keywords = ['login', 'secure', 'bank', 'account', 'verify', 'update', 'support', 'admin', 'rewards']
    df['contains_sensitive_keyword'] = df['Domain'].apply(lambda x: 1 if any(keyword in x.lower() for keyword in sensitive_keywords) else 0)
    df['has_ip_address'] = df['Domain'].apply(lambda x: 1 if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", x) else 0)
    
    df['is_new_domain'] = (df['WHOIS.domain_age_days'] <= 180).astype(int)
    df['is_short_lifespan'] = ((df['WHOIS.domain_lifespan_days'] > 0) & (df['WHOIS.domain_lifespan_days'] <= 366)).astype(int)
    df['has_short_cert'] = ((df['TLS.cert_lifespan_days'] > 0) & (df['TLS.cert_lifespan_days'] <= 90)).astype(int)
    return df

# --- 4. Prediction Logic ---
def predict_domain_batch(domain_df, artifacts):
    gate_processed = artifacts['preprocessor_gate'].transform(domain_df)
    gate_preds = artifacts['gatekeeper_model'].predict(gate_processed)
    gate_labels = artifacts['le_gate'].inverse_transform(gate_preds)
    
    final_predictions = np.copy(gate_labels)
    malicious_indices = np.where(gate_labels == 'Malicious')[0]
    
    if len(malicious_indices) > 0:
        malicious_data = domain_df.iloc[malicious_indices]
        malice_processed = artifacts['preprocessor_malice'].transform(malicious_data)
        malice_preds = artifacts['malice_model'].predict(malice_processed)
        malice_labels = artifacts['le_malice'].inverse_transform(malice_preds)
        final_predictions[malicious_indices] = malice_labels
        
    return final_predictions

# --- 5. Main Execution Block ---
if __name__ == '__main__':
    artifacts = load_artifacts()
    if artifacts:
        parser = argparse.ArgumentParser(description="Phishing Detection Tool - Reads domains from a file.")
        parser.add_argument("filepath", default="domains.txt", nargs='?', help="Path to a text file with domains.")
        args = parser.parse_args()

        try:
            with open(args.filepath, 'r') as f:
                domains_to_process = [line.strip() for line in f if line.strip()]
            if not domains_to_process:
                print(f"Error: Input file '{args.filepath}' is empty."); exit()
        except FileNotFoundError:
            print(f"Error: Input file '{args.filepath}' not found."); exit()

        detection_time = datetime.now()
        output_filename = f"phishing_report_{detection_time.strftime('%Y%m%d_%H%M%S')}.xlsx"
        
        print("\n" + "="*50)
        print(f"Processing {len(domains_to_process)} domains from '{args.filepath}'...")
        print(f"Results will be saved incrementally to '{output_filename}'")
        print("="*50)

        is_first_batch = True
        
        # Process domains in batches
        for i in tqdm(range(0, len(domains_to_process), BATCH_SIZE), desc="Overall Progress"):
            batch_domains = domains_to_process[i:i + BATCH_SIZE]
            enriched_data = []
            
            with ThreadPoolExecutor(max_workers=MAX_THREADS) as executor:
                future_to_domain = {executor.submit(process_single_domain, domain): domain for domain in batch_domains}
                
                for future in tqdm(as_completed(future_to_domain), total=len(batch_domains), desc=f"Batch {i//BATCH_SIZE + 1}", leave=False):
                    try:
                        data = future.result()
                        enriched_data.append(data)
                    except Exception as exc:
                        print(f"'{future_to_domain[future]}' generated an exception: {exc}")
            
            if not enriched_data:
                continue

            # Create DataFrame from the batch results
            df_batch = pd.DataFrame(enriched_data)
            df_batch.rename(columns={'TLS.tls_subject_mismatch': 'tls_subject_mismatch'}, inplace=True)
            df_featured = feature_engineer_live(df_batch)
            
            # Get predictions for the batch
            predictions = predict_domain_batch(df_featured, artifacts)
            
            # Assemble the report DataFrame for this batch
            report_df = pd.DataFrame()
            report_df['Application_ID'] = APPLICATION_ID
            report_df['Source of detection'] = 'Automated Script'
            report_df['Identified Phishing/Suspected Domain Name'] = df_featured['Original Domain']
            report_df['Phishing/Suspected Domains (i.e. Class Label)'] = predictions
            report_df['Corresponding CSE Domain Name'] = np.where(predictions == 'Benign', df_featured['Original Domain'], 'N/A')
            report_df['Critical Sector Entity Name'] = 'N/A'
            report_df['Domain Registration Date'] = df_featured['WHOIS.creation_date_str']
            report_df['Registrar Name'] = df_featured['WHOIS.registrar']
            report_df['Registrant Name or Registrant Organisation'] = df_featured['WHOIS.registrant_name']
            report_df['Registrant Country'] = df_featured['WHOIS.registrant_country']
            report_df['Name Servers'] = df_featured['WHOIS.name_servers']
            report_df['Hosting IP'] = df_featured['Hosting IP']
            report_df['Hosting ISP'] = 'N/A'
            report_df['Hosting Country'] = 'N/A'
            report_df['DNS Records (if any)'] = df_featured['DNS Records (if any)']
            report_df['Evidence file name'] = 'N/A'
            report_df['Date of detection (DD-MM-YYYY)'] = detection_time.strftime('%d-%m-%Y')
            report_df['Time of detection (HH-MM-SS)'] = detection_time.strftime('%H-%M-%S')
            report_df['Date of Post (If detection is from Source: social media)'] = 'N/A'
            report_df['Remarks (If any)'] = 'N/A'

            # Write/Append to Excel
            if is_first_batch:
                # For the first batch, write with the header
                report_df.to_excel(output_filename, index=False, engine='openpyxl')
                is_first_batch = False
            else:
                # For subsequent batches, append without the header
                with pd.ExcelWriter(output_filename, mode='a', engine='openpyxl', if_sheet_exists='overlay') as writer:
                    report_df.to_excel(writer, index=False, header=False, startrow=writer.sheets['Sheet1'].max_row)

        print("\n" + "="*50)
        print(f"✓ Processing complete. Final report saved to: {output_filename}")
        print("="*50)