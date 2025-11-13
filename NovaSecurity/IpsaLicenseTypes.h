#pragma once

// Copyright 2010 TNEI Services Ltd
//
// Product: Ipsa/locking
// Author: John Heath
//
// $Id$
//

// IPSA UID - 16 bytes long (4 words)
class UIDData {
public:
	unsigned int nUID;						  // Generated UID
	// word boundary
	unsigned int nMAC : 16;					  // MAC Address
	unsigned int nPSig : 8;					  // Program signature
	unsigned int nVSig : 8;					  // Version signature
	// word boundary
	unsigned int nDay : 8;					  // Day 0-32
	unsigned int nMonth : 4;					  // Month 0 - 15
	unsigned int nYear : 8;					  // Year 0 - 63
	unsigned int nOpt : 8;					  // Options - beta in here...
	unsigned int nFiller1 : 4;				  // filler for blowfish
	// word boundary
	unsigned int nFiller2 : 32;				  // filler for blowfish
	void Zero()
	{
		nUID = 0;
		nMAC = 0;
		nPSig = 0;
		nVSig = 0;
		nDay = 0;
		nMonth = 0;
		nYear = 0;
		nOpt = 0;
		nFiller1 = 0;
		nFiller2 = 0;
	}
};

// IPSA old license structure - 16 bytes long

struct SIpsaLicenseOldStruct {
	unsigned int nUserSig : 16;				  // User signature byte
	unsigned int nInsDay : 8;					  // Install day
	unsigned int nInsMonth : 4;				  // Install month
	unsigned int nInsYear : 6;				  // Install year (0-64,0 = 2000)
	unsigned int nExpYear : 6;				  // expiry year (0-64, 0 = 2000)
	unsigned int nLicType : 8;				  // License Type
	unsigned int nLicSize : 4;				  // License Size
	unsigned int nUID;						  // Machine UID
	unsigned int nExpDay : 8;					  // expiry day
	unsigned int nExpMonth : 4;				  // expiry month
	unsigned int nsFeat : 16;					  // Features  - 16 bits  
	unsigned int nProgSig : 16;				  // Program signature
};

// IPSA license - 16 bytes long (4 words)
class IpsaLicenseData {
public:
	unsigned int nMacUID : 16;				  // MAC address bytes
	unsigned int nInsDay : 8;				      // Install day
	unsigned int nInsMonth : 4;				  // Install month
	unsigned int nExpMonth : 4;				  // expiry month
	// word boundary
	unsigned int nInsYear : 6;				  // Install year (0-64,0 = 2000)
	unsigned int nExpYear : 6;				  // expiry year (0-64, 0 = 2000)
	unsigned int nLicType : 8;				  // License Type
	unsigned int nLicSize : 4;				  // License Size
	unsigned int nExpDay : 8;					  // expiry day
	// word boundary
	unsigned int nUID : 32;					  // Machine UID
	// word boundary
	unsigned int nsFeat : 16;					  // Features  - 16 bits  
	unsigned int nProgSig : 8;				  // Program signature
	unsigned int nVersionSig : 8;				  // Version signature
};

// IPSA software network license - 24 bytes long (6 words)
class IpsaNetLicenseData {
public:
	unsigned int nMacUID : 16;				  // MAC address bytes
	unsigned int nInsDay : 8;				      // Install day
	unsigned int nInsMonth : 4;				  // Install month
	unsigned int nExpMonth : 4;				  // expiry month
	// word boundary
	unsigned int nInsYear : 6;				  // Install year (0-64,0 = 2000)
	unsigned int nExpYear : 6;				  // expiry year (0-64, 0 = 2000)
	unsigned int nLicType : 8;				  // License Type
	unsigned int nLicSize : 4;				  // License Size
	unsigned int nExpDay : 8;					  // expiry day
	// word boundary
	unsigned int nUID : 32;					  // Machine UID
	// word boundary
	unsigned int nsFeat : 16;					  // Features  - 16 bits  
	unsigned int nProgSig : 8;				  // Program signature
	unsigned int nVersionSig : 8;				  // Version signature
	// word boundary
	unsigned int nLicenses : 12;				  // Number of licenses (max 4095)
	unsigned int nUnused : 20;				  // Unused 
	// word boundary
	unsigned int nUnused1 : 32;				  // Unused 
};

namespace IpsaLicenseTypes {
	//
	// feature index in SRM definitions

	// *NB* as we are using a hybrid approach - these really define the program
	// not the feautures - features are defined in HASP memory...

		// IPSA
	const unsigned int c_IPSAEducation = 0x01;		// Education (teaching)
	const unsigned int c_IPSAResearch = 0x02;		// Research (educational)
	const unsigned int c_IPSASmall = 0x03;		// Small
	const unsigned int c_IPSAMedium = 0x04;		// Medium
	const unsigned int c_IPSALarge = 0x05;		// Large
	const unsigned int c_IPSAMax = 0x06;		// Max size

	// Engines
	const unsigned int c_EngEducation = 0x0B;		// Education (teaching)
	const unsigned int c_EngResearch = 0x0C;		// Research (educational)
	const unsigned int c_EngSmall = 0x0D;		// Small
	const unsigned int c_EngMedium = 0x0E;		// Medium
	const unsigned int c_EngLarge = 0x0F;		// Large
	const unsigned int c_EngMax = 0x10;		// Max size

	// Faps
	const unsigned int c_FAPS = 0x15;		// FAPS

	// EPP
	const unsigned int c_EPP = 0x1F;		// EPP

	// License offset in HL memory
	const int c_FeatureOffset = 32;		// Offset

	// busbar size - for license data
	const int c_UnlimitedBus = 0x00;
	const int c_EduBus = 0x01;
	const int c_SmallBus = 0x02;
	const int c_MediumBus = 0x04;
	const int c_LargeBus = 0x08;

	// busbar size - for IPSA
#if defined linux || defined _WIN64
	const int c_UnlimitedSize = 50122;
#else
	const int c_UnlimitedSize = 25122;
#endif
	const int c_EduSize = 50;
	const int c_SmallSize = 100;
	const int c_MediumSize = 300;
	const int c_LargeSize = 800;

	const int c_AppAll = 0; // used to scan all keys
	const int c_AppIPSA = 1;
	const int c_AppEngines = 2;
	const int c_AppFAPS = 3;
	const int c_AppEPP = 4;
	const int c_AppIlmLicense = 5;

	// IPSA license codes - NB these match old IPSA 1.6 DC/SC/TG folded to DC

	const int c_FeatureBase = 0x0003;	  // Load flow/Fault level license
	const int c_FeatureTS = 0x0004;	  // TS license
	const int c_FeatureHarm = 0x0010;	  // harmonics license
	const int c_FeaturePC = 0x0020;	  // P&C license
	const int c_FeatureUDM = 0x0040;	  // UDM license
	const int c_FeatureDC = 0x0380;	  // DC license
	const int c_FeatureReliable = 0x0400;	  // Reliability license
	const int c_FeatureUnbalanced = 0x02000;	  // Unbalanced license
	const int c_FeatureArcFlash = 0x04000;	  // Arc Flash
	//const int c_FeatureCIMImport	= 0x06000;	  // CIM Import
	//const int c_FeatureCIMExport	= 0x08000;	  // CIM Export

	// license types
	const int c_Release = 0x01;		  // is a Release license
	const int c_Beta = 0x02;		  // is a Beta license
	const int c_ExpiryDate = 0x04;		  // Use expiry date

	const int c_LicBaseYear = 110; 		  // Base year for this licensing scheme
	const int c_LicBaseMonth = 5; 		  // Base month for this licensing scheme

	const unsigned int c_BlowSeed[] = { 0xbb2e7eca,0x7d6891ab };

	// version signatures
	const unsigned int c_IPSAVer16_Sig = 0x06;		  // IPSA+ 1.6 signature
	const unsigned int c_IPSAVer17_Sig = 0x07;		  // IPSA+ 1.7 signature
	const unsigned int c_IPSAVer20_Sig = 0x10;		  // IPSA+ 2.0 signature
	const unsigned int c_IPSAVer21_Sig = 0x11;		  // IPSA+ 2.1 signature
	const unsigned int c_IPSAVer22_Sig = 0x12;		  // IPSA+ 2.2 signature
	const unsigned int c_IPSAVer23_Sig = 0x13;		  // IPSA+ 2.3 signature
	const unsigned int c_IPSAVer24_Sig = 0x14;		  // IPSA+ 2.4 signature
	const unsigned int c_IPSAVer25_Sig = 0x15;		  // IPSA+ 2.5 signature
	const unsigned int c_IPSAVer26_Sig = 0x16;		  // IPSA+ 2.6 signature
	const unsigned int c_IPSAVer27_Sig = 0x17;		  // IPSA+ 2.7 signature
	const unsigned int c_IPSAVer28_Sig = 0x18;		  // IPSA+ 2.8 signature
	const unsigned int c_IPSAVer29_Sig = 0x19;		  // IPSA+ 2.9 signature
	const unsigned int c_IPSAVer210_Sig = 0x20;		  // IPSA 2.10 signature

	const unsigned int c_EngVer23_Sig = 0x03;		  // Engines 2.3 signature
	const unsigned int c_EngVer24_Sig = 0x04;		  // Engines 2.4 signature

	const unsigned int c_EPPVer27_Sig = 0x01;		  // EPP 2.7 signature
	const unsigned int c_EPPVer28_Sig = 0x02;		  // EPP 2.8 signature

	const unsigned int c_FAPSVer31_Sig = 0x01;		  // FAPS 3.1 signature
	const unsigned int c_FAPSVer32_Sig = 0x02;		  // FAPS 3.2 signature

	const int c_LockNone = -1;
	const int c_LockHardware = 0;
	const int c_LockNetwork = 1;
	const int c_LockSoftware = 2;
	const int c_LockSoftNetwork = 3;
	const int c_LockSentinel = 4;
};

// old license structure - used to read old licenses...

namespace IpsaOldLicense {
	// license type
	const int c_LicProgStd = 0x01;		  // is a Release license
	const int c_LicProgBeta = 0x02;		  // is a Beta license
	const int c_LicUseExpiry = 0x04;		  // Use expiry date
	const int c_LicProgEducation = 0x08;		  // Education mode - 40 (small)
	const int c_LicProgV2x = 0x10;		  // IPSA 2x
	const int c_LicProgPlus = 0x20;		  // IPSA+
	const int c_LicProgEngines = 0x40;		  // Engines
	const int c_LicProgGidean = 0x80;		  // Gidean

	// license size
	const int c_LicStdSize = 0x00;		  // Standard = 2112 bus
	const int c_LicSmallSize = 0x01;		  // small = 25
	const int c_LicMediumSize = 0x02;		  // medium = 100
	const int c_LicLargeSize = 0x04;		  // large = 300 bus
	const int c_Lic800Size = 0x08;       // 800 bus


	// IPSA 2x and IPSA + license codes
	const int c_LicLoadFlow = 0x0001;	  // Load flow license
	const int c_LicFaultLevel = 0x0002;	  // Fault Level license
	const int c_LicTransient = 0x0004;	  // TS license
	const int c_LicHarmonics = 0x0010;	  // harmonics license
	const int c_LicProtection = 0x0020;	  // P&C license
	const int c_LicUDM = 0x0040;	  // UDM license
	const int c_LicDC = 0x0080;	  // DC license
	const int c_LicStatic = 0x0100;	  // Static converter license
	const int c_LicTandem = 0x0200;	  // Tandem Generator license
	const int c_LicNonLinDevs = 0x0400;	  // Non Linear devs license
	// IPSA+ license codes
	const int c_LicPSSEIO = 0x0800;	  // PSSE I/O
	const int c_LicAutomation = 0x1000;	  // Automation
	// unused
	const int c_LicOPF = 0x2000;	  // OPF
	const int c_LicUnusedLast3 = 0x4000;	  // last 3 unused
	const int c_LicUnusedLast4 = 0x8000;	  // last 4 unused

	const unsigned int c_BlowSeed[] = { 0xbb2e7eca,0x7d6891ab };
	const unsigned int c_IPSA2xSig = 0x0E;		  // IPSA 2x signature
	const unsigned int c_IPSAEngine = 0x0F;		  // IPSA 2x signature
	const unsigned int c_IPSA1_0Sig = 0x01;		  // IPSA+ 1.0 signature
	const unsigned int c_IPSA1_1Sig = 0x02;		  // IPSA+ 1.1 signature
	const unsigned int c_IPSA1_3Sig = 0x03;		  // IPSA+ 1.3 signature
	const unsigned int c_IPSA1_4Sig = 0x04;		  // IPSA+ 1.4 signature
	const unsigned int c_IPSA1_5Sig = 0x05;		  // IPSA+ 1.5 signature
	const unsigned int c_IPSA1_6Sig = 0x06;		  // IPSA+ 1.6 signature

	//  Program license types
	enum ProgLicenseType {
		LicenseIpsa2X = 0,
		LicenseIpsaPlus = 1,
		LicenseEngines = 2,
		LicenseGidean3X = 3
	};

};
