// NovaSecurity.cpp : This file contains the 'main' function. Program execution begins and ends there.
//

#include "PrecompiledSecurity.h"

#include "NovaSecurity.h"
#include "IpsaLicenseTypes.h"
#include "IpsaRegistry.h"
#include "sentinel_api.h"

using std::string;

using namespace IpsaLicenseTypes;


NovaSecurity::NovaSecurity()
	: NovaSecurity(0, 0, false)
{
    //Sentinel::Api api;
    //auto keys = api.getAccessibleKeys();

    //for (const auto& key : keys) {
    //    SentinelLogin(key);

    //    if (SentinelLogin(Sentinel::FeatureId::Nova)) {
    //        SetLicenseScheme(c_LockSentinel);
    //        break;
    //    }
    //}

}

NovaSecurity::NovaSecurity(const int nApplication, const int nVersion, const bool bBeta, const time_t& releaseDate)
    : m_nApplication(nApplication), m_nVersion(nVersion), m_bBeta(bBeta)
{
    m_pRegistry = new IpsaRegistry();
    m_nLicenseScheme = IpsaLicenseTypes::c_LockNone;
    m_Key = std::make_unique<Sentinel::Key>(releaseDate);
}

NovaSecurity::~NovaSecurity()
{
    if (m_pRegistry) {
        delete m_pRegistry;
        m_pRegistry = nullptr;
    }
}

bool NovaSecurity::WriteLicenseScheme(string& strError)
{
    bool bWritten = false;
    if (m_pRegistry) {
        m_pRegistry->SetSentinelLDKKeyID(m_Key->getKeyId());
        bWritten = m_pRegistry->WriteLockType(m_nApplication, m_bBeta, m_nLicenseScheme, strError);
    }
    return bWritten;
}

bool NovaSecurity::ReadLicenseScheme(string& strError)
{
    bool bRead = false;

    if (m_pRegistry) {
        m_nLicenseScheme = m_pRegistry->ReadLockType(m_nApplication, m_bBeta, strError);
        if (m_nLicenseScheme == IpsaLicenseTypes::c_LockNone || strError != "") {
            if (strError == "") {
                strError = "unset";
            }
        }
        else {
            bRead = true;
        }
    }

    return bRead;
}

void NovaSecurity::SetLicenseScheme(const int nScheme) { m_nLicenseScheme = nScheme; }

int NovaSecurity::GetLicenseScheme() const { return m_nLicenseScheme; }

bool NovaSecurity::SentinelLogin(int64_t keyId)
{
    return m_Key->login(keyId);
}

bool NovaSecurity::SentinelLogin(Sentinel::FeatureId featureId)
{
    return m_Key->login(featureId);
}

void NovaSecurity::SentinelLogout()
{
    return m_Key->logout();
}

bool NovaSecurity::SentinelLogout(Sentinel::FeatureId featureId)
{
    return m_Key->logout(featureId);
}

Sentinel::Product NovaSecurity::SentinelGetProduct() const
{
    return m_Key->getProduct();
}

bool NovaSecurity::HasCIMImport() const
{
    if (m_nLicenseScheme == IpsaLicenseTypes::c_LockSentinel) {
        return m_Key->check(Sentinel::FeatureId::CIMImport);
    }
    return false;
}

bool NovaSecurity::HasBase() const
{
    if (m_nLicenseScheme == IpsaLicenseTypes::c_LockSentinel) {
        return m_Key->check(Sentinel::FeatureId::Base);
    }
    return false;
}

bool NovaSecurity::HasNova() const
{
    if (m_nLicenseScheme == IpsaLicenseTypes::c_LockSentinel) {
        return m_Key->check(Sentinel::FeatureId::Nova);
    }
    return false;
}

bool NovaSecurity::hasFeature(int id)
{
    Sentinel::FeatureId featureId = static_cast<Sentinel::FeatureId>(id);

    Sentinel::Api api;
    auto keys = api.getAccessibleKeys();

    for (const auto& key : keys) {
        SentinelLogin(key);

        if (SentinelLogin(featureId)) {
            SetLicenseScheme(c_LockSentinel);
            
            return true;
        }
    }

    return false;
}

int64_t NovaSecurity::GetSentinelLDKLicenseIDFromEnvVariable()
{
    int64_t result = 0;

    std::string envVar = "IPSALDKLICENSE";
    std::string licenseKeyStr = "";

#ifndef _WIN32

    licenseKeyStr = getenv(envVar.c_str());

#endif

    if (!licenseKeyStr.empty() && licenseKeyStr.size() <= 18)
    {
        int64_t licenseKey;
        std::istringstream iss(licenseKeyStr);
        iss >> licenseKey;
        result = licenseKey;
    }
    else
    {
        std::cout << "\nError: The Sentinel LDK license ID stored in " << envVar << ": "
            << licenseKeyStr << " has to be an 18-digit number or less" << std::endl;
        result = 0;
    }

    return result;
}

int64_t NovaSecurity::CheckSentinelLDKLicenseIDFromEnvVariable()
{
    int64_t result = 0;
    int64_t licenseKey = GetSentinelLDKLicenseIDFromEnvVariable();

    if (licenseKey == 0) return result;

    int nLock = GetLicenseScheme();
    SetLicenseScheme(c_LockSentinel);

    Sentinel::Api api;
    auto keys = api.getAccessibleKeys();

    if (keys.size() != 0)
    {
        std::cout << "\nNumber of Sentinel LDK licenses found: " << keys.size() << ", list:" << std::endl;
        for (const auto& i : keys)
        {
            std::cout << i << std::endl;
        }

        auto it = keys.find(licenseKey);
        if (it != keys.end())
        {
            result = licenseKey;
        }
        else
        {
            std::cout << "Error: The Sentinel LDK license ID: " << licenseKey
                << " is not among the licenses set in the system." << std::endl;
            result = 0;
        }
    }
    else
    {
        std::cout << "Error: No Sentinel LDK licenses set in the system." << std::endl;
    }

    return result;
}

bool NovaSecurity::SetSentinelLDKLicenseFromEnvVariable()
{
    bool result = false;
    string strError = "";

    int64_t licenseKey = CheckSentinelLDKLicenseIDFromEnvVariable();

    if (licenseKey == 0) return result;

    if (SentinelLogin(licenseKey))
    {
        auto product = SentinelGetProduct();
        for (const auto& feature : product.getFeatures())
        {
            SentinelLogin(feature.id_);
        }

        result = true;

        std::cout << "Sentinel LDK license with ID: " << licenseKey << " has been activated." << std::endl;

        if (WriteLicenseScheme(strError))
        {
            std::cout << "The license has been written in the registry.\n" << std::endl;
        }
        else
        {
            std::cout << "Error: It was not possible to write the selected Sentinel LDK license in the registry." << std::endl;
        }

    }
    else
    {
        std::cout << "Error: It was not possible to connect to the selected Sentinel LDK license." << std::endl;
    }

    return result;
}


//int main() {
//    NovaSecurity novaSec;
//    //std::cout << "has nova " << novaSec.HasNova();
//    std::cout << "has nova " << novaSec.hasFeature(16);
//
//    return 0;
//}