# Adjustly
## README.md - User Documentation

Video: https://youtu.be/2lfXk51tr4Y

Here is the example policy I used in my video, which you can also use to test out the webiste: https://www.fema.gov/pdf/nfip/manual201205/content/15_policy.pdf

It specifically is a flood policy. 

To test the other events, you can use this policy document which is more general: 
https://www.maine.gov/pfr/insurance/sites/maine.gov.pfr.insurance/files/inline-files/apc220-ho-policy-jacket.pdf?utm_source=chatgpt.com


Adjustly is a web application designed to help users understand dense or confusing insurance policy documents. Many insurance policies contain important details about what is covered, what is excluded, and what responsibilities the policyholder has, but this information is often scattered or hidden within long paragraphs. Adjustly allows the user to paste in raw policy text and automatically generates a structured summary that highlights deductibles, limits, exclusions, covered items, and other relevant sections. The goal is not to replace a professional but to provide a clear and accessible overview for someone reading the policy for the first time. The application does not rely on artificial intelligence or external APIs; instead, it uses a series of carefully designed regular expressions and pattern-matching rules to analyze the text.

Using Adjustly begins with creating an account. The site includes a simple registration and login system that stores user credentials in a local SQLite database. Once logged in, the user is taken to the dashboard, where they can either submit a new policy for analysis or review past analyses. Submitting a new analysis is straightforward: the user chooses an insurance event type, pastes the text into the form, and clicks submit. Adjustly processes the text and displays the results in a clean, organized layout. Each section of the output is easy to read, showing items such as the deductible, coverage limits, building versus personal property coverage, timing requirements, exclusions, perils, and more. The program also generates a short “overview” paragraph that summarizes the tone and structure of the policy based on what was detected, as well as what we think the overall “risk” score is, representing what we think the risk of a lack of payout is. 

Running Adjustly requires having Python setup. After downloading the project, the user installs dependencies with "pip install -r requirements.txt". The next step is simply to run "python app.py". When the app starts for the first time, it automatically checks whether the SQLite database file exists and creates it if necessary. This ensures that the project should work immediately on macOS or Windows without any special setup. The user can then open a browser and visit "http://127.0.0.1:5000" to begin using the site. No environmental variables  are required for Adjustly to function. The project’s root directory contains all required files, including README.md, DESIGN.md, requirements.txt, and the application code.

The structure of Adjustly follows the organizational model I used in the finance problem set. The main server logic and all routes live in app.py. The analysis functions, authentication helper, and password-strength checker are located in "helpers.py". HTML templates are stored in the "templates/" directory and make use of Jinja to render dynamic content. Static assets such as CSS are stored in the "static/" folder. 

