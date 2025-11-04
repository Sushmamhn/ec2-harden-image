#!/bin/bash
set -euo pipefail

CI_DIR="/home/ec2-user/cis"
FIX_DIR="$CI_DIR/cis-fix-script"
RESULT_DIR="$CI_DIR/cis-results"
SCAP_VERSION="0.1.77"
SCAP_ARCHIVE="scap-security-guide-${SCAP_VERSION}.zip"
SCAP_URL="https://github.com/ComplianceAsCode/content/releases/download/v${SCAP_VERSION}/${SCAP_ARCHIVE}"
FIX_ARCHIVE="cis-fix-script.zip"
FIX_ARCHIVE_URL="https://cis-al2-hardening-scripts.s3.eu-north-1.amazonaws.com/${FIX_ARCHIVE}"
LOGFILE="/var/log/cis_bootstrap.log"

echo "=== CIS Bootstrap Started at $(date) ===" | tee "$LOGFILE"

# 1. Install prerequisites
echo "[*] Installing prerequisites..." | tee -a "$LOGFILE"
sudo yum update -y >> "$LOGFILE" 2>&1
sudo yum install -y unzip rsync audit >> "$LOGFILE" 2>&1
sudo yum install openscap-utils -y >> "$LOGFILE" 2>&1
sudo yum install openscap-scanner -y >> "$LOGFILE" 2>&1
sudo yum swap curl-minimal curl -y >> "$LOGFILE" 2>&1

#sudo yum remove openscap-utils openscap-scanner -y
#sudo yum swap curl curl-minimal -y

# 2. Prepare workspace
echo "[*] Setting up directories..." | tee -a "$LOGFILE"
sudo mkdir -p "$CI_DIR" "$FIX_DIR" "$RESULT_DIR"
sudo chown -R ec2-user:ec2-user "$CI_DIR"
cd "$CI_DIR"

# 3. Download & unpack fix scripts
echo "[*] Downloading fix scripts..." | tee -a "$LOGFILE"
if [ ! -f "$FIX_ARCHIVE" ]; then
  sudo curl -sSL "$FIX_ARCHIVE_URL" -o "$FIX_ARCHIVE" >> "$LOGFILE" 2>&1
fi
echo "[*] Unpacking fix scripts..." | tee -a "$LOGFILE"
sudo unzip -qo "$FIX_ARCHIVE" -d "$FIX_DIR"
sudo mv "$FIX_DIR"/cis-fix-script/* "$FIX_DIR"/
sudo rmdir "$FIX_DIR"/cis-fix-script
sudo chmod +x "$FIX_DIR"/*.sh
echo "Unzip Complted.. " | tee -a "$LOGFILE"

# 4. Execute partition and mount fixes
# echo "[*] Applying partition and mount fixes..." | tee -a "$LOGFILE"
# sudo bash "$FIX_DIR/partition_andsecure_mounting_home_var_temp.sh" >> "$LOGFILE" 2>&1

# 5. Download and unpack SCAP content
echo "[*] Downloading SCAP content version $SCAP_VERSION..." | tee -a "$LOGFILE"
if [ ! -f "$SCAP_ARCHIVE" ]; then
  sudo curl -sSL "$SCAP_URL" -o "$SCAP_ARCHIVE" >> "$LOGFILE" 2>&1
fi
sudo unzip -qo "$SCAP_ARCHIVE" -d "$CI_DIR"

# 6. Evaluate CIS Level1 & Level2
SCAP_DIR="$CI_DIR/scap-security-guide-${SCAP_VERSION}"
PROFILE_L1="xccdf_org.ssgproject.content_profile_cis_server_l1"
PROFILE_L2="xccdf_org.ssgproject.content_profile_cis"


cd "$SCAP_DIR"
mkdir -p /home/ec2-user/cis/cis-results //fix
echo "[*] Running CIS Level 1 scan and generating fixes..." | tee -a "$LOGFILE"
sudo oscap xccdf eval --profile "$PROFILE_L1"   ssg-al2023-ds.xml | tee "$RESULT_DIR/cis-level-1-first-scan.txt" || {
    echo "[!] Warning: OSCAP exited with non-zero code but continuing script..."
}
echo "[*] Generating fixes for CIS Level 1..." | tee -a "$LOGFILE"
sudo oscap xccdf generate fix --profile "$PROFILE_L1"   ssg-al2023-ds.xml \
  > "$RESULT_DIR/cis-fix-l1.sh" 2>&1


echo "[*] Running CIS Level 2 scan and generating fixes..." | tee -a "$LOGFILE"
sudo oscap xccdf eval --profile "$PROFILE_L2"   ssg-al2023-ds.xml | tee "$RESULT_DIR/cis-level-2-first-scan.txt" || {
    echo "[!] Warning: OSCAP exited with non-zero code but continuing script..."
}
echo "[*] Generating fixes for CIS Level 2..." | tee -a "$LOGFILE"
sudo oscap xccdf generate fix --profile "$PROFILE_L2"   ssg-al2023-ds.xml \
  > "$RESULT_DIR/cis-fix-l2.sh" 2>&1

# 7. Extract failed rules
cd "$RESULT_DIR"
pwd
echo "[*] Extracting failed rules..." | tee -a "$LOGFILE"
sudo grep -B3 '^Result[[:space:]]\+fail' cis-level-1-first-scan.txt | grep '^Rule' | awk '{print $2}' \
  > raw-failed-l1.txt
sudo grep -B3 '^Result[[:space:]]\+fail' cis-level-2-first-scan.txt | grep '^Rule' | awk '{print $2}' \
  > raw-failed-l2.txt

# 8. Filter allowed rules
PASS_LIST="$FIX_DIR/pass-this-check-for-cis.txt"
if [ ! -f "$PASS_LIST" ]; then
  echo "Error: pass list $PASS_LIST missing" | tee -a "$LOGFILE" && exit 1
fi

echo "[*] Filtering failed rules..." | tee -a "$LOGFILE"
sudo grep -vxFf "$PASS_LIST" raw-failed-l1.txt > final-failed-l1.txt
sudo grep -vxFf "$PASS_LIST" raw-failed-l2.txt > final-failed-l2.txt

# 9. Generate final remediation scripts

echo "[*] Generating final remediation scripts for L1..." | tee -a "$LOGFILE"
sudo bash "$FIX_DIR/filter-fix-script.sh" \
  --fix-script "$RESULT_DIR/cis-fix-l1.sh" \
  --failed-rules "$RESULT_DIR/final-failed-l1.txt" \
  --output "$RESULT_DIR/final-remediation-l1.sh"

echo "[*] Generating final remediation scripts for L2..." | tee -a "$LOGFILE"
sudo bash "$FIX_DIR/filter-fix-script.sh" \
  --fix-script "$RESULT_DIR/cis-fix-l2.sh" \
  --failed-rules "$RESULT_DIR/final-failed-l2.txt" \
  --output "$RESULT_DIR/final-remediation-l2.sh"

sudo chmod +x "$RESULT_DIR/final-remediation-"*.sh

# 10. Patching the CIS L1 and L2
echo "Patching the L1 checks" | tee -a "$LOGFILE"
sudo bash  "$RESULT_DIR/final-remediation-l1.sh"
echo "Patching the L2 checks" | tee -a "$LOGFILE"
sudo bash  "$RESULT_DIR/final-remediation-l2.sh"


# 11. Evaluate CIS Level1 & Level2 after fixes
cd "$SCAP_DIR"

echo "[*] Running CIS Level 1 scan after fixes..." | tee -a "$LOGFILE" | tee -a "$LOGFILE"
oscap xccdf eval --profile "$PROFILE_L1"   ssg-al2023-ds.xml | tee "$RESULT_DIR/cis-level-1-final-scan.txt" || {
    echo "[!] Warning: OSCAP exited with non-zero code but continuing script..." | tee -a "$LOGFILE"
}

echo "[*] Running CIS Level 2 scan after fixes..." | tee -a "$LOGFILE" | tee -a "$LOGFILE"
oscap xccdf eval --profile "$PROFILE_L2"   ssg-al2023-ds.xml | tee "$RESULT_DIR/cis-level-2-final-scan.txt" || {
    echo "[!] Warning: OSCAP exited with non-zero code but continuing script..." | tee -a "$LOGFILE"
}

# 12. Cleaning the final scan files
echo "Removing ther Starting Line..." | tee -a "$LOGFILE"
sudo sed '/^--- Starting Evaluation ---/d' $RESULT_DIR/cis-level-1-final-scan.txt | tr -d '\r' > $RESULT_DIR/cis-level-1-final-scan-clean-result.txt
sudo sed '/^--- Starting Evaluation ---/d' $RESULT_DIR/cis-level-2-final-scan.txt | tr -d '\r' > $RESULT_DIR/cis-level-2-final-scan-clean-result.txt

# 13. Running CIS Score Calculator
echo "=== CIS Score for L1 Scan ==="  | tee -a "$LOGFILE"
python3 $FIX_DIR/cis-score.py $RESULT_DIR/cis-level-1-final-scan-clean-result.txt
echo "=== CIS Score for L2 Scan ==="  | tee -a "$LOGFILE"
python3 $FIX_DIR/cis-score.py $RESULT_DIR/cis-level-2-final-scan-clean-result.txt

# 10. Completion and cleanup
echo "Creating backup for logs and results.." | tee -a "$LOGFILE"
# cp "$LOGFILE" "$RESULT_DIR"
# zip -r "$CI_DIR/cis-scan-result_and_logs.zip" "$RESULT_DIR"
#echo "Uploading File to S3 Bucket...." | tee -a "$LOGFILE"
#Logic Here
#echo "Cleaning Up in progress..." | tee -a "$LOGFILE"
#rm -r "$LOGFILE" "$CI_DIR"
# sudo apt-get purge -y libopenscap25t64 openscap-utils unzip curl
# sudo apt-get autoremove -y
# sudo apt-get clean
#echo "CleanUP Done.." | tee -a "$LOGFILE" | tee -a "$LOGFILE"
echo "=== CIS Bootstrap Completed at $(date) ===" | tee -a "$LOGFILE"