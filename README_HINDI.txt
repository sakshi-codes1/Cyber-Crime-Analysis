CYBER CRIME ANALYSIS – MULTI-USER PROJECT
Class XII Informatics Practices

PROJECT FEATURES
1. Multiple users can register and log in.
2. Every account has its own username and password.
3. Shared dashboard displays category-wise cybercrime data.
4. Bar chart and pie chart are generated using Matplotlib.
5. Admin can add and delete aggregate statistics.
6. MySQL Connector connects Python to the MySQL database.

IMPORTANT
- This project needs a computer or hosted server with MySQL Server installed and running.
- Google Colab is not a simple always-on MySQL hosting service. For easiest local use, run on a computer with MySQL installed.
- Do not put real personal information, bank details, phone numbers or actual victim details in this school project.
- Do not use the sample database as an official complete list of cybercrime categories.

SETUP
1. Install Python 3.10 or newer.
2. Install MySQL Server and create a database user.
3. Open MySQL Workbench or MySQL command line.
4. Run the complete schema.sql file.
5. Open a terminal in this project folder and run:
      pip install -r requirements.txt
6. Set database environment variables:
      DB_HOST=localhost
      DB_USER=your_mysql_username
      DB_PASSWORD=your_mysql_password
      DB_NAME=cybercrime_db

7. Create the administrator account once:
      python create_admin.py
   Choose a private admin username and a strong password.

8. Start the app:
      streamlit run app.py

9. Open the local address shown by Streamlit in your browser.
10. Other users on the same computer/network can open the app address if the computer firewall/network allows it. For internet-wide access, the app and MySQL database must be deployed to a secure hosting service.

DATA SOURCE
NCRB, Crime in India 2024, Table 9A.3 – Cyber Crime Motives:
https://www.ncrb.mha.gov.in/uploads/files/TABLE9A31.pdf

The initial records are All-India 2024 motive totals from the table. The categories are motives/classifications in the NCRB table, not a universal list of cybercrime techniques. The "Others" category is included as published. The dashboard displays only the seeded categories and should be labelled accordingly.

SECURITY NOTES
- Passwords are stored as salted PBKDF2 hashes, not plain text.
- SQL statements use parameter placeholders.
- Do not share admin credentials.
- For a real public deployment, add HTTPS, backups, stronger admin controls, rate limiting and privacy/legal review.
