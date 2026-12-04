def classify(value):
    try:
        if value > 10:
            return 'large'
        return 'small'
    except TypeError:
        return 'invalid'

class Counter:
    def __init__(self, start=0):
        self.value = start
    def increment(self):
        self.value += 1
        return self.value

if __name__ == '__main__':
    print(classify(7))
