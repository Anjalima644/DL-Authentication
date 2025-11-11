
#include <SPI.h>
#include <MFRC522.h>
#include <string.h>
#include "Aqua_rfid.h"

//#define CARD_UPDATE

#define CARD_SENSE (15U)

#define RST_PIN         9          // Configurable, see typical pin layout above
#define SS_PIN          10         // Configurable, see typical pin layout above

bool card_detected = false;
#define DL_AUTH  "DL_AUTH"
struct dl_info_s
{
/* Card unique ID */
  unsigned char card_uid[16];

/* Structure signature for validation */
  char sign[8];

/* DL information */
  char dl_num[32];
  char lic_type[16];

/* DL holder personal information */
  char name[32];
  char adhar[16];
  char dob[12];
  char mb[12];
  char address[256];

/* Degital signature for authentication */
  unsigned char dig_sign[4];
};

union dl_info_u
{
  struct dl_info_s dl_info;
  char data[1024];
};

aqua_rfid rfid;

char msg[32];

union dl_info_u dl;

uint8_t data[18];
const uint8_t data_size = 18;

String command;

bool get_command(String &command){
  unsigned long from  = millis();
  while(Serial.available() == 0){
    if ((millis()-from) > (60000*2)){
      Serial.println(F("Timeout!"));
      return false;
    }
  }
  command = Serial.readString();
  Serial.println(command);
  return true;
}

void print_dl_info()
{
  Serial.print(F("DL information.\n"));
  Serial.print(F("DL number:\t"));
  Serial.println(dl.dl_info.dl_num);

  Serial.print(F("Granted license for:\t"));
  Serial.println(dl.dl_info.lic_type);

  Serial.print(F("DL holder name:\t"));
  Serial.println(dl.dl_info.name);

  Serial.print(F("DL holder adhar number:\t"));
  Serial.println(dl.dl_info.adhar);

  Serial.print(F("DL holder date of birth:\t"));
  Serial.println(dl.dl_info.dob);

  Serial.print(F("DL holder mobile number:\t"));
  Serial.println(dl.dl_info.mb);

  Serial.print(F("DL holder address:\t"));
  Serial.println(dl.dl_info.address);
}

bool read_card()
{
  uint8_t upto = (sizeof(struct dl_info_s) +15)/16;
  int block = 0;
  int trailer_block;
  bool ret = true;
  uint8_t size = data_size;
  Serial.print(F("Reading card details\n"));
  for (int i=0; i < upto; i++)
  {
    uint8_t trailer_block =  (block & ~0x3) + 3;
    if(rfid.read_card(block,trailer_block,data,size) == true)
    {
      memcpy(&dl.data[i*16], data, 16);
    }
    else
    {
      Serial.println(F("Error in reading data"));
      ret = false;
      break;
    }
    block++;
    if ((block & 0x3) == 0x3)
    {
      block++;
    }
    if (block >= 64){
      Serial.print("Exceding size.\n");
      break;
    }
  }
  return ret;
}

bool write_card()
{
  uint8_t upto = (sizeof(struct dl_info_s)+15)/16;
  bool ret = true;  
  int block = 0;
  int trailer_block;
  for (int i=1; i < upto; i++)
  {
    uint8_t size = 16;
    block++;
    if ((block & 0x3) == 0x3)
    {
      block++;
    }
    if (block >= 64){
      Serial.print("Exceding size.\n");
      break;
    }
    uint8_t trailer_block =  (block & ~0x3) + 3;
    memcpy(data, &dl.data[i*16], 16);
    if(rfid.write_card(block,trailer_block,data,size) != true)
    {
      Serial.print(F("Error in writing data:\t"));
      Serial.println(i);
      ret = false;
      break;
    }
  }
  return ret;
}

void digital_signature(struct dl_info_s *dl_info)
{
  unsigned char crc = 0;
  unsigned char *ch = (unsigned char*)dl_info;
#ifdef USE_ENC_SHA256_SIGN
/* ToDo Copute SHA256 and encrypt using RSA3072 */
#else
/* For now just compute CRC */
  while(ch != dl_info->dig_sign)
  {
    crc += *ch++;
  }
  dl_info->dig_sign[0] = crc;
#endif
}

bool validate_digital_signature(struct dl_info_s *dl_info)
{
  bool ret = true;
  unsigned char crc = 0;
  unsigned char *ch = (unsigned char*)dl_info;
#ifdef USE_ENC_SHA256_SIGN
/* ToDo Copute SHA256 and encrypt using RSA3072 */
#else
/* For now just compute CRC */
  while(ch != dl_info->dig_sign)
  {
    crc += *ch++;
  }
  if (dl_info->dig_sign[0] != crc)
  {
    Serial.print("CRC didn't match!\n");
    Serial.print("Expected: ");
    Serial.print((unsigned int)dl_info->dig_sign[0]);
    Serial.print("\tActual: ");
    Serial.println((unsigned int)crc);
    ret = false;
  }
#endif
return ret;
}

bool dl_authenticate(struct dl_info_s * dl_info)
{
  bool ret = true;
  if (read_card() == true)
  {    
    if (strcmp(dl_info->sign, DL_AUTH) == 0)
    {
      ret = validate_digital_signature(dl_info);
    } else 
    {
      Serial.print("Invalid sign.\n");
      ret = false;
    }
  } 
  else
  {
    ret = false;
  }
  return ret;
}

bool update_card()
{
  bool ret = true;
  Serial.print(F("Would you like to configureDL smart card? y/n.\n"));
  if (get_command(command) == true)
  {
    Serial.print(command.c_str());
    Serial.print(strlen(command.c_str()));
    if(command == "y")
    {
      Serial.print(F("Updating DL info into card.\n"));
      memset(&dl.data[16], 0, sizeof(dl)-16);
      strcpy(dl.dl_info.sign,DL_AUTH);
      Serial.print(F("Enter DL number:\n"));
      if (get_command(command) == true)
      {
        strcpy(dl.dl_info.dl_num,command.c_str());
      }
      else
      {
        Serial.print(F("Error in reading dl number.\n"));
        ret = false;
      }
      if (ret == true)
      {
        Serial.print(F("Enter license type:\n"));
        if (get_command(command) == true)
        {
          strcpy(dl.dl_info.lic_type,command.c_str());
        }
        else
        {
          Serial.print(F("Error in reading license type.\n"));
          ret = false;
        }
      }
      if (ret == true)
      {
        Serial.print(F("Enter DL holder name:\n"));
        if (get_command(command) == true)
        {
          strcpy(dl.dl_info.name,command.c_str());
        }
        else
        {
          Serial.print(F("Error in reading DL holder name.\n"));
          ret = false;
        }
      }
      if (ret == true)
      {
        Serial.print(F("Enter DL holder adhar number:\n"));
        if (get_command(command) == true)
        {
          strcpy(dl.dl_info.adhar,command.c_str());
        }
        else
        {
          Serial.print(F("Error in reading DL holder adhar number.\n"));
          ret = false;
        }
      }
      if (ret == true)
      {
        Serial.print(F("Enter DL holder date of birth dd/mm/yyyy format:\n"));
        if (get_command(command) == true)
        {
          strcpy(dl.dl_info.dob,command.c_str());
        }
        else
        {
          Serial.print(F("Error in reading DL holder date of birth.\n"));
          ret = false;
        }
      }
      if (ret == true)
      {
        Serial.print(F("Enter DL holder mobile number:\n"));
        if (get_command(command) == true)
        {
          strcpy(dl.dl_info.mb,command.c_str());
        }
        else
        {
          Serial.print(F("Error in reading DL holder mobile number.\n"));
          ret = false;
        }
      }
      if (ret == true)
      {
        Serial.print(F("Enter DL holder address:\n"));
        if (get_command(command) == true)
        {
          strcpy(dl.dl_info.address,command.c_str());
        }
        else
        {
          Serial.print(F("Error in reading DL holder address.\n"));
          ret = false;
        }
      }
      if (ret == true)
      {
        digital_signature(&dl.dl_info);
        Serial.println(F("Please verfiy the details."));
        print_dl_info();
        Serial.print(F("Would you like to update into card.\n"));
        if(get_command(command) == true)
        {
          if(command == "y")
          {
            Serial.println(F("Show the card again."));
            rfid.init();
            while (rfid.is_new_card() == false);
            Serial.println(F("Updating into the card"));
            if(write_card() == true)
            {
              Serial.println(F("Updated card successfully."));
            }
          }
        }
      }
    }
    else
    {
      Serial.print(F("Not updating\n"));
      ret = false;      
    }
  }
  else
  {
    Serial.print(F("Error in getting command.\n"));
    ret = false;
  }
  return ret;
}

void setup() {
	Serial.begin(9600);		// Initialize serial communications with the PC
	while (!Serial);		// Do nothing if no serial port is opened (added for Arduinos based on ATMEGA32U4)
	SPI.begin();			// Init SPI bus
	delay(4);				// Optional delay. Some board do need more time after init to be ready, see Readme
	//Serial.println(F("Scan PICC to see UID, SAK, type, and data blocks..."));
  // initialize digital pin LED_BUILTIN as an output.
  pinMode(CARD_SENSE,OUTPUT);
  digitalWrite(CARD_SENSE, HIGH);  // turn the LED on (HIGH is the voltage level)
  rfid.init();
  Serial.print(F("DL Authentication....\n"));
  
}
bool flag = false;
void loop() {
#ifndef CARD_UPDATE
  if (rfid.is_new_card() == true)
  {
    if (dl_authenticate(&dl.dl_info) == true)
    {
      digitalWrite(CARD_SENSE, LOW);  // turn the LED on (HIGH is the voltage level)
      Serial.println(F("Switching LED on"));
      Serial.print(F("DL Authentication passed.\n"));
      print_dl_info();
    }
    else
    {
      Serial.print(F("DL Authentication failed.\n"));
    } 
  }
#else  
  if (rfid.is_new_card() == true)
  {
    if (read_card() == true)
    {
      update_card();
    }
  }
#endif
}
