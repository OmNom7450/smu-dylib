// SMUProfile.h — профиль игрока на устройстве (Documents/smu_profile.json) и логика покупок.
// Стартовые значения берутся из start.json, цены — из shop_catalog.json:
//   { "<ID покупки>": { "amount": <цена>, "currency": "cash" | "coins" | "keys" } }
#import <Foundation/Foundation.h>

@interface SMUProfile : NSObject
+ (instancetype)shared;

// Текущий баланс: {"coins":..,"cash":..,"keys":..,...}
- (NSDictionary *)inventory;

// start.json, в котором "inventory" заменён на актуальный баланс игрока.
// consumeMail:YES — письма из "_mail" отдаются ОДИН раз (id запоминается в профиле), дальше "_mail" пуст.
// consumeMail:NO  — только показать ещё не доставленные письма, ничего не отмечая.
- (NSDictionary *)startDocumentConsumingMail:(BOOL)consume;

// Ищет в тексте (путь + query + тело) первый токен, совпадающий с ID из каталога. nil — не найдено.
- (NSString *)catalogItemInText:(NSString *)text;

// Покупка: проверка цены/баланса, списание, сохранение.
// Возвращает {"ok":BOOL,"error":..,"price":..,"currency":..,"balance":..,"inventory":{..}}.
- (NSDictionary *)purchaseItem:(NSString *)itemId;

// Костюмы игрока в строгом формате "ID:cards:rank:timestamp:spidey_power,seed,stamina".
// Хранятся в inventory["Costumes"] (ключ "inventory", не "_inventory") и уходят игре в документе профиля.
- (NSInteger)pieceCountForId:(NSString *)pid;
- (void)setPieceCount:(NSInteger)n forId:(NSString *)pid;
- (NSString *)costumeLineForId:(NSString *)sid;
- (void)setCostumeLine:(NSString *)line forId:(NSString *)sid;

// Для отладки (/__smu/profile).
- (NSDictionary *)snapshot;
@end
