#pragma once


class IpsaRegistry {

public:
	IpsaRegistry();
	~IpsaRegistry();

	static int LockType(const std::string& strType);
	static void LockType(const int nLockType, std::string& strLockType);

private:
	std::string m_strHomeDir;	
	bool m_bCanReadRgy;
	bool m_bCanWriteRgy;
	int64_t m_sentinelLDKKeyID;

#ifdef _WIN32
	void GetRgyLicenseKey(const int nApplication, char* name) const;
//#else
//	bool GetUnixFileName(const int nApplication, const bool bBeta, std::string& strName);
//	bool ReadUnixLicense(const int nApplication, const bool bBeta, std::string& strLockType,
//		unsigned char* ucReference, unsigned char* ucLicense,
//		std::string& strError, bool readSentinelLDKID = true);
//	bool WriteUnixLicense(const int nApplication, const bool bBeta, const std::string& strLockType,
//		unsigned char* ucReference, unsigned char* ucLicense,
//		std::string& strError);
#endif

public:
	int ReadLockType(const int nApplication, const bool bBeta, std::string& strError);
	void SetSentinelLDKKeyID(int64_t id) { m_sentinelLDKKeyID = id; }
	void SetSentinelLDKKeyID(std::string& StrId);
	int64_t GetSentinelLDKKeyID() { return m_sentinelLDKKeyID; }

	bool WriteLockType(const int nApplication, const bool bBeta, const int nLockType, std::string& strError);
};


	