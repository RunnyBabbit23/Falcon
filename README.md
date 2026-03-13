# CrowdStrike Falcon Image Scanner for Azure

Scans container images with the CrowdStrike Falcon API before deploying to Azure. Configured for the **US-GOV-1** cloud environment.

---

## Prerequisites

- Python 3.9+
- CrowdStrike Falcon subscription with **Falcon Container Security** enabled
- Azure Container Registry (ACR)
- ACR connected to Falcon Console (see [Connect ACR](#connect-acr-to-falcon))

---

## Setup

### 1. Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/Falcon.git
cd Falcon
```

### 2. Create and activate a virtual environment

```bash
python3 -m venv .venv
source .venv/bin/activate        # macOS/Linux
.venv\Scripts\activate           # Windows
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure credentials

Copy the example env file and fill in your CrowdStrike API keys:

```bash
cp .env.example .env
```

Edit `.env`:

```
FALCON_CLIENT_ID=your_client_id_here
FALCON_CLIENT_SECRET=your_client_secret_here
```

> **Never commit `.env` to git.** It is already listed in `.gitignore`.

---

## Getting CrowdStrike API Credentials

1. Log in to the [Falcon Console](https://falcon.laggar.gcw.crowdstrike.com) (US-GOV-1)
2. Navigate to **Support & Resources → API Clients & Keys**
3. Click **Add new API client**
4. Give it a name (e.g. `image-scanner`) and enable these scopes:

   | Scope | Permission |
   |---|---|
   | Falcon Container Image | Read |
   | Container Images | Read |
   | Container Vulnerabilities | Read |

5. Copy the **Client ID** and **Client Secret** into your `.env` file

---

## Connect ACR to Falcon

Before scans will return results, Falcon must be able to pull and assess images from your Azure Container Registry.

1. In the Falcon Console go to **Cloud Security → Container Registries**
2. Click **Add new registry** and select **Azure Container Registry**
3. Enter your ACR login server (e.g. `myacr.azurecr.io`)
4. Provide credentials — an ACR service principal with **AcrPull** role is recommended:

   ```bash
   az ad sp create-for-rbac \
     --name falcon-acr-reader \
     --role AcrPull \
     --scope $(az acr show --name myacr --query id -o tsv)
   ```

5. Falcon will begin assessing images on the next push to ACR

---

## Usage

### Verify your credentials

Run this first to confirm your API keys are working:

```bash
python scan_image.py verify-auth
```

Expected output:
```
Auth status: 200 (OK)
```

---

### Scan an image

```bash
python scan_image.py scan \
  --registry myacr.azurecr.io \
  --repository myapp \
  --tag v1.0.0
```

**Options:**

| Flag | Required | Description |
|---|---|---|
| `--registry` | Yes | ACR login server (e.g. `myacr.azurecr.io`) |
| `--repository` | Yes | Image repository name (e.g. `myapp`) |
| `--tag` | Yes | Image tag (e.g. `v1.0.0` or a git SHA) |
| `--fail-on` | No | Severity that blocks deployment: `critical` (default), `high`, or `none` |

**Example with custom threshold:**

```bash
python scan_image.py scan \
  --registry myacr.azurecr.io \
  --repository myapp \
  --tag v1.0.0 \
  --fail-on high
```

**Example output — blocked:**
```
==================================================
  Image      : myacr.azurecr.io/myapp:v1.0.0
  Policy     : fail
  Critical   : 3
  High       : 7
  Medium     : 12
  Low        : 4
==================================================

BLOCKED: Critical vulnerabilities found. Deployment halted.
```

**Example output — approved:**
```
==================================================
  Image      : myacr.azurecr.io/myapp:v1.0.0
  Policy     : pass
  Critical   : 0
  High       : 0
  Medium     : 2
  Low        : 8
==================================================

APPROVED: Image cleared for deployment to Azure.
```

---

## GitHub Actions CI/CD Pipeline

The included workflow at [.github/workflows/azure-deploy.yml](.github/workflows/azure-deploy.yml) automates the full pipeline on every push to `main`:

```
Push to main
    ↓
Build Docker image
    ↓
Push to ACR
    ↓
CrowdStrike Falcon scan    ← blocks here if vulnerabilities found
    ↓
Deploy to Azure
```

### Set up GitHub Secrets

In your GitHub repository go to **Settings → Secrets and variables → Actions** and add:

| Secret | Value |
|---|---|
| `FALCON_CLIENT_ID` | Your CrowdStrike API Client ID |
| `FALCON_CLIENT_SECRET` | Your CrowdStrike API Client Secret |
| `ACR_REGISTRY` | e.g. `myacr.azurecr.io` |
| `ACR_USERNAME` | ACR service principal app ID |
| `ACR_PASSWORD` | ACR service principal password |

### Add your Azure deploy step

Edit the last step in [.github/workflows/azure-deploy.yml](.github/workflows/azure-deploy.yml) with your specific deployment command, for example:

**Azure Container Instances (ACI):**
```yaml
- name: Deploy to ACI
  run: |
    az container create \
      --resource-group my-rg \
      --name myapp \
      --image $ACR_REGISTRY/$IMAGE_REPOSITORY:$IMAGE_TAG \
      --registry-login-server $ACR_REGISTRY \
      --registry-username ${{ secrets.ACR_USERNAME }} \
      --registry-password ${{ secrets.ACR_PASSWORD }}
```

**Azure Kubernetes Service (AKS):**
```yaml
- name: Deploy to AKS
  run: |
    az aks get-credentials --resource-group my-rg --name my-aks
    kubectl set image deployment/myapp myapp=$ACR_REGISTRY/$IMAGE_REPOSITORY:$IMAGE_TAG
```

---

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Image approved — safe to deploy |
| `1` | Blocked by vulnerabilities, API error, or missing assessment |

---

## Project Structure

```
Falcon/
├── .env.example                      # Credential template
├── .env                              # Your credentials (git-ignored)
├── .gitignore
├── requirements.txt
├── scan_image.py                     # Main scanner script
└── .github/
    └── workflows/
        └── azure-deploy.yml          # GitHub Actions pipeline
```
