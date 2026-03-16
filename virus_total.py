import requests
import os
from dotenv import load_dotenv

# Load the API key from the .env file (we'll create that next)
load_dotenv()

API_KEY = os.getenv('VIRUSTOTAL_API_KEY')
BASE_URL = 'https://www.virustotal.com/api/v3'

def check_domain(domain):
    """Check a domain using VirusTotal API"""
    headers = {
        'x-apikey': API_KEY
    }
    
    try:
        # Ask VirusTotal about this domain
        response = requests.get(f'{BASE_URL}/domains/{domain}', headers=headers)
        
        # If the request worked (status 200 means OK)
        if response.status_code == 200:
            data = response.json()  # Turn the response into a Python dictionary
            
            # Get the analysis stats
            last_analysis_stats = data['data']['attributes']['last_analysis_stats']
            
            # Count how many security tools said it's malicious or suspicious
            malicious = last_analysis_stats.get('malicious', 0)
            suspicious = last_analysis_stats.get('suspicious', 0)
            
            # Calculate a simple risk score (0-100)
            if malicious > 0:
                risk_score = 80   # High risk
            elif suspicious > 0:
                risk_score = 50   # Medium risk
            else:
                risk_score = 10   # Low risk
                
            # Return all the info we got
            return {
                'success': True,
                'risk_score': risk_score,
                'malicious': malicious,
                'suspicious': suspicious,
                'harmless': last_analysis_stats.get('harmless', 0)
            }
        else:
            # Something went wrong with the API call
            return {'success': False, 'error': f'API error: {response.status_code}'}
    except Exception as e:
        # Some other error (like no internet)
        return {'success': False, 'error': str(e)}

# This part runs if you run this file by itself (for testing)
if __name__ == '__main__':
    # Test with google.com
    result = check_domain('google.com')
    print(result)
    