# Behavior Drift-Based Explainable Trust Assessment for Adaptive Cyber Threat Intelligence

## Small Description

A browser-based security extension that monitors webpage behaviour, identifies potentially suspicious activities, and provides explainable trust assessments to help users understand possible cyber threats while browsing.

## About

**Behavior Drift-Based Explainable Trust Assessment for Adaptive Cyber Threat Intelligence** is a project designed to improve browser security through webpage behaviour monitoring and explainable trust assessment.

Traditional security approaches may not always provide users with clear explanations about suspicious webpage activities. This project addresses this challenge by monitoring selected webpage behaviours, such as hidden iframe creation, suspicious overlays, unexpected pop-ups, clipboard access attempts, and DOM modifications.

The collected behavioural evidence is analysed using predefined rules to assess webpage trust. The extension provides human-readable explanations through its dashboard, helping users understand the reasons behind the assessment.

## Features

- Monitors selected webpage activities.
- Identifies potentially suspicious behavioural indicators.
- Uses rule-based behavioural analysis.
- Updates trust assessment based on accumulated evidence.
- Provides human-readable explanations.
- Supports browser-level security awareness.
- Designed to support adaptive cyber threat intelligence.

## Requirements

- **Operating System:** Windows 10/11 or Linux.
- **Browser:** Google Chrome or a compatible Chromium-based browser.
- **Programming Language:** JavaScript.
- **Frontend Technologies:** HTML and CSS.
- **Browser Integration:** Browser Extension APIs.
- **Development Environment:** Visual Studio Code.
- **Version Control:** Git and GitHub.
- **Additional Requirements:** A compatible browser for loading and testing the extension.

*Note: Update this list according to the technologies and dependencies actually used in your implementation.*

## System Architecture

The system follows a behaviour-monitoring and trust-assessment workflow:

1. User visits a webpage.
2. Browser extension monitors selected webpage activities.
3. Behavioural events are collected.
4. Predefined rules analyse the detected events.
5. Trust assessment is updated based on accumulated evidence.
6. Explainable results are displayed through the extension dashboard.

**Architecture Diagram:** Add your actual project architecture diagram here.

## Output

### Output 1 – Browser Extension Interface

The user accesses the browser extension to view its monitoring and trust-assessment features.

<img width="680" height="666" alt="image" src="https://github.com/user-attachments/assets/fe93d1b0-b95a-4263-8c96-aeed253d611f" />


### Output 2 – Webpage Behaviour Monitoring

The extension monitors selected webpage activities and records detected behavioural indicators.
<img width="1208" height="579" alt="image" src="https://github.com/user-attachments/assets/660dcf30-a254-403d-b35b-f9894f895f3b" />


### Output 3 – Trust Assessment

The system evaluates collected behavioural evidence and updates the webpage trust assessment according to its implemented rules.

<img width="1170" height="507" alt="image" src="https://github.com/user-attachments/assets/2e3a98db-e9a1-4240-9083-e7746fec10a7" />

### Output 4 – Explainable Results
<img width="942" height="617" alt="image" src="https://github.com/user-attachments/assets/1bebee58-4677-4b97-999b-f131e4dcccc2" />


The dashboard displays detected activities and human-readable explanations to help users understand the assessment.

**Screenshots:** Add actual screenshots of your working browser extension and dashboard here.

## Results and Impact

The project demonstrates a behaviour-based approach to identifying potentially suspicious webpage activities. By combining behavioural monitoring, rule-based analysis, and explainable trust assessment, it helps users understand possible webpage security risks.

The project aims to improve browser security awareness and provide transparent information about suspicious webpage behaviour.

## Future Enhancements

- Improve behavioural analysis techniques.
- Explore machine learning methods for identifying changing webpage behaviour.
- Enhance real-time monitoring and threat detection.
- Improve the accuracy and explainability of trust assessments.

## Articles Published / References

1. A. L. Buczak and E. Guven, “A survey of data mining and machine learning methods for cyber security intrusion detection,” *IEEE Communications Surveys & Tutorials*, vol. 18, no. 2, pp. 1153–1176, 2016. DOI: [10.1109/COMST.2015.2494502](https://doi.org/10.1109/COMST.2015.2494502).

2. G. Rjoub et al., “A survey on explainable artificial intelligence for cybersecurity,” *IEEE Transactions on Network and Service Management*, vol. 20, no. 4, pp. 5115–5140, 2023. DOI: [10.1109/TNSM.2023.3282740](https://doi.org/10.1109/TNSM.2023.3282740).

3. M. A. Shyaa et al., “Evolving cybersecurity frontiers: A comprehensive survey on concept drift and feature dynamics aware machine and deep learning in intrusion detection systems,” *Engineering Applications of Artificial Intelligence*, vol. 137, Art. no. 109143, 2024. DOI: [10.1016/j.engappai.2024.109143](https://doi.org/10.1016/j.engappai.2024.109143).
