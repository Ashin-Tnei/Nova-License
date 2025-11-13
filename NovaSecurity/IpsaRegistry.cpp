
#include "PrecompiledSecurity.h"

#include "IpsaLicenseTypes.h"
#include "IpsaRegistry.h"

using std::string;

namespace {
	const int c_nReferenceSize = 16;
	const int c_nLicenseSize = 16;
	const int c_nNetLicenseSize = 24;
	const int c_nMinValidMacAddress = 1000;

#ifdef _WIN32
	const string c_strIpsaRgyKey = "Software\\IPSA Software\\Preferences\\IPSA\\";
	const string c_strEnginesRgyKey = "Software\\IPSA Software\\Preferences\\Engines\\";
	const string c_strFapsRgyKey = "Software\\IPSA Software\\Preferences\\Faps\\";
	const string c_strEppRgyKey = "Software\\IPSA Software\\Preferences\\Epp\\";
	const string c_strIlmLicenseRgyKey = "Software\\IPSA Software\\Preferences\\IlmLicense\\";
#else
	const std::string c_strIpsaDirectory = ".ipsa"; // ipsa setup/startup directory
	const std::string c_strIpsaRgyFile = "Ipsa";
	const std::string c_strEnginesRgyFile = "Engines";
	const std::string c_strFapsRgyFile = "Faps";
	const std::string c_strEppRgyFile = "EPP";
	const std::string c_strIlmLicenseRgyFile = "IlmLicense";
#endif
};

IpsaRegistry::IpsaRegistry()
{
	m_sentinelLDKKeyID = 0;

#ifdef linux

	m_strHomeDir = getenv("HOME"); // Windows???

	m_bCanReadRgy = false;
	m_bCanWriteRgy = false;

	string strDir = m_strHomeDir + "/" + c_strIpsaDirectory;

	if (access(strDir.c_str(), 0) == 0) {
		struct stat sStat;
		stat(strDir.c_str(), &sStat);
		if (sStat.st_mode & S_IFDIR) {
			m_bCanReadRgy = true;
		}
		else {
			// oops - not a dir!!
		}
	}
	else {
		if (errno == ENOENT) { 	// dont exist - try and make it....
			mode_t nMode = 0755;
			int nStatus = mkdir(strDir.c_str(), nMode);
			if (nStatus == 0) {
				m_bCanReadRgy = true;
				m_bCanWriteRgy = true;
			}
		}
	}
#else
	m_bCanReadRgy = true;
	m_bCanWriteRgy = true;
#endif
}

IpsaRegistry::~IpsaRegistry()
{
}

//static
int IpsaRegistry::LockType(const string& strType)
{
	if (strType == "Hardware") {
		return IpsaLicenseTypes::c_LockHardware;
	}
	if (strType == "Network") {
		return IpsaLicenseTypes::c_LockNetwork;
	}
	if (strType == "Software") {
		return IpsaLicenseTypes::c_LockSoftware;
	}
	if (strType == "SoftNetwork") {
		return IpsaLicenseTypes::c_LockSoftNetwork;
	}
	if (strType == "Sentinel LDK") {
		return IpsaLicenseTypes::c_LockSentinel;
	}

	return IpsaLicenseTypes::c_LockNone;
}

//static
void IpsaRegistry::LockType(const int nLockType, string& strLockType)
{
	switch (nLockType) {
	case IpsaLicenseTypes::c_LockHardware:
		strLockType = "Hardware";
		break;

	case IpsaLicenseTypes::c_LockNetwork:
		strLockType = "Network";
		break;
	case IpsaLicenseTypes::c_LockSoftware:
		strLockType = "Software";
		break;
	case IpsaLicenseTypes::c_LockSoftNetwork:
		strLockType = "SoftNetwork";
		break;
	case IpsaLicenseTypes::c_LockSentinel:
		strLockType = "Sentinel LDK";
		break;
	default:
		strLockType = "None";
	}
}

int IpsaRegistry::ReadLockType(const int nApplication, const bool bBeta, string& strError)
{
	int nLockType = IpsaLicenseTypes::c_LockNone;
	string strLockType;
	string strLockID;
	strError.clear();

#ifdef _WIN32
	HKEY hkResult;
	unsigned long dwDisposition, dwType, dwSize;
	char value[256];

	BOOL bReadLockType = FALSE;
	BOOL bReadLockID = FALSE;
	char keyname[256];
	char keyID[256];

	GetRgyLicenseKey(nApplication, keyname);

	if (RegCreateKeyExA(HKEY_CURRENT_USER, keyname, 0, NULL, REG_OPTION_NON_VOLATILE, KEY_READ, NULL,
		&hkResult, &dwDisposition) == ERROR_SUCCESS) {
		if (dwDisposition == REG_OPENED_EXISTING_KEY) {

			// Read key ID needed by sentinel LDK
			dwSize = 256;
			strcpy(keyID, "KeyID");
			if (RegQueryValueExA(hkResult, keyID, NULL, &dwType, (unsigned char*)&value[0], &dwSize) == ERROR_SUCCESS) {
				if (dwType == REG_SZ) {
					bReadLockID = TRUE;
					strLockID = value;
					SetSentinelLDKKeyID(strLockID);
				}
			}

			if (bBeta) {
				strcpy(keyname, "BetaLockType");
			}
			else {
				strcpy(keyname, "LockType");
			}

			dwSize = 256;
			if (RegQueryValueExA(hkResult, keyname, NULL, &dwType, (unsigned char*)&value[0], &dwSize) == ERROR_SUCCESS) {
				if (dwType == REG_SZ) {
					bReadLockType = TRUE;
					strLockType = value;
					nLockType = LockType(strLockType);
				}
			}
		}
	}
#else
	unsigned char ucReference[256];
	unsigned char ucLicense[256];

	if (ReadUnixLicense(nApplication, bBeta, strLockType, ucReference, ucLicense, strError)) {
		nLockType = LockType(strLockType);
	}
#endif
	return nLockType;
}

bool IpsaRegistry::WriteLockType(const int nApplication, const bool bBeta, const int nLockType, string& strError)
{
	bool bOK = false;
	string strLockType;
	strError.clear();

	LockType(nLockType, strLockType);

#ifdef _WIN32
	HKEY hkResult;
	unsigned long dwDisposition, dwType, dwSize;
	char value[256];
	char keyname[256];
	char keyid[256];

	GetRgyLicenseKey(nApplication, keyname);

	dwSize = 256;
	dwType = REG_SZ;

	if (RegCreateKeyExA(HKEY_CURRENT_USER, keyname, 0, NULL, REG_OPTION_NON_VOLATILE, KEY_ALL_ACCESS, NULL,
		&hkResult, &dwDisposition) == ERROR_SUCCESS) {
		dwSize = strLockType.size() + 1;
		strcpy(value, strLockType.c_str());
		if (bBeta) {
			strcpy(keyname, "BetaLockType");
		}
		else {
			strcpy(keyname, "LockType");
		}
		RegSetValueExA(hkResult, keyname, 0, dwType, (LPBYTE)value, dwSize);

		// Write key ID needed by sentinel LDK
		strcpy(keyid, "KeyID");
		std::string strKeyID = std::to_string(GetSentinelLDKKeyID());
		strcpy(value, strKeyID.c_str());
		dwSize = strKeyID.size() + 1;
		RegSetValueExA(hkResult, keyid, 0, dwType, (LPBYTE)value, dwSize);
		RegCloseKey(hkResult);
		bOK = true;
	}
	else {
		strError = "Failed to write lock info on register";
	}
#else
	unsigned char ucReference[256];
	unsigned char ucLicense[256];
	string strText;

	ReadUnixLicense(nApplication, bBeta, strText, ucReference, ucLicense, strError, false);
	bOK = WriteUnixLicense(nApplication, bBeta, strLockType, ucReference, ucLicense, strError);
#endif // _WIN32
	return bOK;
}


#ifdef _WIN32
// private
void IpsaRegistry::GetRgyLicenseKey(const int nApplication, char* name) const
{
	strcpy(name, "");

	switch (nApplication) {
	case IpsaLicenseTypes::c_AppIPSA:
		strcpy(name, c_strIpsaRgyKey.c_str());
		break;
	case IpsaLicenseTypes::c_AppEngines:
		strcpy(name, c_strEnginesRgyKey.c_str());
		break;
	case IpsaLicenseTypes::c_AppFAPS:
		strcpy(name, c_strFapsRgyKey.c_str());
		break;
	case IpsaLicenseTypes::c_AppEPP:
		strcpy(name, c_strEppRgyKey.c_str());
		break;
	case IpsaLicenseTypes::c_AppIlmLicense:
		strcpy(name, c_strIlmLicenseRgyKey.c_str());
		break;
	default:
		break;
	}
}
#endif

void IpsaRegistry::SetSentinelLDKKeyID(std::string& StrId)
{
	m_sentinelLDKKeyID = 0;
	std::istringstream iss(StrId);
	iss >> m_sentinelLDKKeyID;
}