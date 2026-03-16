import os
from sendgrid import SendGridAPIClient
from sendgrid.helpers.mail import Mail
from dotenv import load_dotenv

# Load the secret keys from the .env file
load_dotenv()

# Get the SendGrid API key from .env / environment
SENDGRID_API_KEY = os.getenv("SENDGRID_API_KEY")

# This must be the email address you verified in SendGrid
FROM_EMAIL = os.getenv("SENDGRID_FROM_EMAIL")

def send_questionnaire_email(vendor_name, vendor_email, questionnaire_link):
    """Send a questionnaire link to a vendor"""

    if not SENDGRID_API_KEY:
        raise RuntimeError(
            "Missing SENDGRID_API_KEY. Set it in your environment or .env file."
        )
    if not FROM_EMAIL:
        raise RuntimeError(
            "Missing SENDGRID_FROM_EMAIL. Set it in your environment or .env file."
        )
    
    # Create the email message
    message = Mail(
        from_email=FROM_EMAIL,
        to_emails=vendor_email,
        subject=f'Security Questionnaire for {vendor_name}',
        html_content=f'''
        <html>
            <body style="font-family: Arial, sans-serif;">
                <h2>Security Assessment Request</h2>
                <p>Hello {vendor_name},</p>
                <p>We are requesting that you complete our security questionnaire as part of our vendor risk management process.</p>
                <p><strong>Please click the button below to complete the questionnaire:</strong></p>
                <p>
                    <a href="{questionnaire_link}" 
                       style="background-color: #4CAF50; color: white; padding: 10px 20px; 
                              text-decoration: none; border-radius: 5px; display: inline-block;">
                       Complete Questionnaire
                    </a>
                </p>
                <p>This link is unique to your company and should not be shared.</p>
                <p>Thank you for your cooperation.</p>
            </body>
        </html>
        '''
    )
    
    try:
        # Create a SendGrid client and send the email
        sg = SendGridAPIClient(SENDGRID_API_KEY)
        response = sg.send(message)
        print(f"Email sent to {vendor_name}. Status code: {response.status_code}")
        return True
    except Exception as e:
        print(f"Error sending email: {str(e)}")
        return False

# This part runs if you run this file by itself (for testing)
if __name__ == '__main__':
    # Test it with your own email address
    send_questionnaire_email("Test Vendor", "dchakazira@gmail.com", "http://127.0.0.1:5000/questionnaire/test123")